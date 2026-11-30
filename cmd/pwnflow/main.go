package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pwnflow/pwnflow/internal/config"
	"github.com/pwnflow/pwnflow/internal/dependencies"
	findingengine "github.com/pwnflow/pwnflow/internal/findings"
	"github.com/pwnflow/pwnflow/internal/kerberos"
	"github.com/pwnflow/pwnflow/internal/ldaptransport"
	"github.com/pwnflow/pwnflow/internal/password"
	"github.com/pwnflow/pwnflow/internal/preflight"
	"github.com/pwnflow/pwnflow/internal/storage"
	"github.com/pwnflow/pwnflow/internal/trust"
	"github.com/pwnflow/pwnflow/internal/tui"
	"golang.org/x/term"
)

var version = "0.1.0"

type findingsSelection struct {
	db       *storage.DB
	domain   string
	target   string
	targetID int64
}

func openFindingsSelection(ctx context.Context, root, domain, target string) (findingsSelection, error) {
	resultsRoot := filepath.Join(root, "results")
	if domain != "" {
		cleanDomain, err := config.SafePathPart(domain)
		if err != nil {
			return findingsSelection{}, fmt.Errorf("invalid findings domain: %w", err)
		}
		domain = cleanDomain
	} else {
		entries, err := os.ReadDir(resultsRoot)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return findingsSelection{}, fmt.Errorf("findings database not found: %s", filepath.Join(resultsRoot, "<domain>", "enumeration.db"))
			}
			return findingsSelection{}, fmt.Errorf("cannot inspect findings directory %s: %w", resultsRoot, err)
		}
		var domains []string
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			path := filepath.Join(resultsRoot, entry.Name(), "enumeration.db")
			if info, statErr := os.Stat(path); statErr == nil && info.Mode().IsRegular() {
				domains = append(domains, entry.Name())
			}
		}
		if len(domains) == 0 {
			return findingsSelection{}, fmt.Errorf("findings database not found under %s", resultsRoot)
		}
		if len(domains) > 1 {
			return findingsSelection{}, fmt.Errorf("multiple findings databases found; specify --domain (available: %s)", strings.Join(domains, ", "))
		}
		domain = domains[0]
	}

	dbPath := filepath.Join(resultsRoot, domain, "enumeration.db")
	db, err := storage.OpenReadOnly(dbPath)
	if err != nil {
		return findingsSelection{}, fmt.Errorf("cannot open findings database %s read-only: %w", dbPath, err)
	}
	closeOnError := func(err error) (findingsSelection, error) {
		_ = db.Close()
		return findingsSelection{}, err
	}
	addresses, err := db.TargetAddresses(ctx, domain)
	if err != nil {
		return closeOnError(fmt.Errorf("cannot read findings assessments: %w", err))
	}
	if target != "" {
		target, err = config.SafeTargetPart(target)
		if err != nil {
			return closeOnError(fmt.Errorf("invalid findings target: %w", err))
		}
	} else if len(addresses) == 1 {
		target = addresses[0]
	} else if len(addresses) == 0 {
		return closeOnError(fmt.Errorf("findings database contains no assessments for domain %q", domain))
	} else {
		return closeOnError(fmt.Errorf("multiple assessments found; specify --dc-ip or --target (available: %s)", strings.Join(addresses, ", ")))
	}
	targetID, err := db.TargetID(ctx, domain, target)
	if err != nil {
		return closeOnError(fmt.Errorf("assessment %s/%s was not found in findings database: %w", domain, target, err))
	}
	return findingsSelection{db: db, domain: domain, target: target, targetID: targetID}, nil
}

// multiFlag collects a repeatable string flag in order.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(value string) error {
	*m = append(*m, value)
	return nil
}

func main() {
	configureCLIFlagSet()
	args := os.Args[1:]
	if len(args) == 1 && hasHelpArgument(args) {
		printFullHelp(os.Stdout)
		return
	}
	if len(args) == 0 {
		printShortUsage(os.Stderr)
		os.Exit(2)
	}
	dcIP := flag.String("dc-ip", "", "domain controller IP address")
	targetAlias := flag.String("target", "", "deprecated alias for --dc-ip")
	domain := flag.String("domain", "", "Active Directory domain")
	username := flag.String("username", "", "username")
	passwordFlag := flag.String("password", "", "password (avoid on shared systems)")
	hashFlag := flag.String("hash", "", "log in with the account's NT hash instead of a password (NT, :NT or LM:NT); not combined with --password")
	kerberosFlag := flag.Bool("kerberos", false, "log in with a Kerberos ticket cache (KRB5CCNAME, or --ccache)")
	ccacheFlag := flag.String("ccache", "", "Kerberos ticket cache file to log in with; implies --kerberos")
	pfxFlag := flag.String("pfx", "", "log in with a certificate (PFX/P12): a TGT is obtained through PKINIT and used as a Kerberos login")
	pfxPassFlag := flag.String("pfx-pass", "", "password protecting the --pfx file, if any")
	insecureSkipVerify := flag.Bool("insecure-skip-verify", false, "skip LDAPS/StartTLS certificate verification (only when the target certificate cannot be validated)")
	flushDB := flag.Bool("flushdb", false, "Clear previous database assessment records before starting; preserve raw evidence")
	resetFindings := flag.Bool("reset-findings", false, "remove derived Findings history for this assessment; original artifacts remain")
	confirmResetFindings := flag.Bool("confirm-reset-findings", false, "confirm --reset-findings")
	reanalyzeLatest := flag.Bool("reanalyze-latest", false, "offline-analyze the latest supported saved artifacts; never starts modules")
	findingsOnly := flag.Bool("findings", false, "browse existing Findings and evidence without network access or execution")
	reportOnly := flag.Bool("report", false, "write a report of the stored Findings to results/<domain>/reports; never starts modules")
	reportFormat := flag.String("format", "md", "report format for --report: md or html")
	var moduleOptionsFlag multiFlag
	flag.Var(&moduleOptionsFlag, "module-options", "value for one module option, as MODULE.KEY=VALUE; repeat for more options")
	flag.Parse()
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	if *reportOnly {
		if *findingsOnly || *flushDB || *resetFindings || *reanalyzeLatest {
			fail(errors.New("--report cannot be combined with --findings, database maintenance or reanalysis flags"))
		}
		root, err := config.ProjectRoot()
		if err != nil {
			fail(err)
		}
		targetValue, err := resolveDCIP(*dcIP, *targetAlias)
		if err != nil {
			fail(err)
		}
		selection, err := openFindingsSelection(ctx, root, *domain, targetValue)
		if err != nil {
			fail(err)
		}
		defer selection.db.Close()
		resultsRoot := filepath.Join(root, "results", selection.domain)
		path, err := tui.WriteReportFormat(ctx, selection.db, selection.targetID, selection.domain, selection.target, resultsRoot, time.Now(), *reportFormat)
		if err != nil {
			fail(err)
		}
		fmt.Fprintf(os.Stdout, "Report written: %s\n", path)
		return
	}
	if *findingsOnly {
		if *flushDB || *resetFindings || *reanalyzeLatest {
			fail(errors.New("--findings cannot be combined with database maintenance or reanalysis flags"))
		}
		root, err := config.ProjectRoot()
		if err != nil {
			fail(err)
		}
		domainValue := *domain
		targetValue, err := resolveDCIP(*dcIP, *targetAlias)
		if err != nil {
			fail(err)
		}
		selection, err := openFindingsSelection(ctx, root, domainValue, targetValue)
		if err != nil {
			fail(err)
		}
		defer selection.db.Close()
		cfg, err := config.NewFindingsOnly(selection.target, selection.domain, root)
		if err != nil {
			fail(err)
		}
		if err := tui.RunFindingsOnly(ctx, cfg, selection.db, selection.targetID, version); err != nil && !errors.Is(err, tui.ErrQuit) {
			fail(err)
		}
		return
	}
	target, targetErr := resolveDCIP(*dcIP, *targetAlias)
	if targetErr != nil {
		fail(targetErr)
	}
	if target == "" || *domain == "" || *username == "" {
		printShortUsage(os.Stderr)
		os.Exit(2)
	}
	passwordValue := *passwordFlag
	passwordProvided, hashProvided := false, false
	flag.Visit(func(f *flag.Flag) {
		passwordProvided = passwordProvided || f.Name == "password"
		hashProvided = hashProvided || f.Name == "hash"
	})
	useCertificate := strings.TrimSpace(*pfxFlag) != ""
	useKerberos := *kerberosFlag || strings.TrimSpace(*ccacheFlag) != ""
	given := 0
	for _, used := range []bool{passwordProvided, hashProvided, useKerberos, useCertificate} {
		if used {
			given++
		}
	}
	if given > 1 {
		fail(errors.New("--password, --hash, --kerberos/--ccache and --pfx cannot be combined; give one credential"))
	}
	ccachePath := ""
	if useKerberos {
		path, err := kerberos.CCachePath(*ccacheFlag)
		if err != nil {
			fail(fmt.Errorf("--kerberos: %w", err))
		}
		ccachePath = path
	}
	ntHash := ""
	if hashProvided {
		parsed, err := config.ParseNTHash(*hashFlag)
		if err != nil {
			fail(fmt.Errorf("--hash: %w", err))
		}
		ntHash = parsed
	}
	if *flushDB && (*resetFindings || *reanalyzeLatest) {
		fail(errors.New("--flushdb cannot be combined with --reset-findings or --reanalyze-latest"))
	}
	if *flushDB {
		root, err := config.ProjectRoot()
		if err != nil {
			fail(err)
		}
		cfg, err := config.New(target, *domain, *username, "", root)
		if err != nil {
			fail(err)
		}
		backupDir := filepath.Join(filepath.Dir(root), "pwnflow-backups")
		report, err := storage.FlushAssessment(ctx, filepath.Join(cfg.ResultsRoot(), "enumeration.db"), cfg.Domain, cfg.Target, backupDir)
		if err != nil {
			fail(fmt.Errorf("--flushdb failed: %w", err))
		}
		fmt.Fprintf(os.Stdout, "Flushed assessment database for %s; removed %d findings, %d observations/evidence links, %d analysis jobs, and %d executions. Backup: %s\n", cfg.Domain, report.Findings, report.Evidence, report.AnalysisJobs, report.Executions, report.BackupPath)
	}
	if *resetFindings {
		if !*confirmResetFindings {
			fail(errors.New("--reset-findings requires --confirm-reset-findings; original artifacts are preserved"))
		}
		root, err := config.ProjectRoot()
		if err != nil {
			fail(err)
		}
		cfg, err := config.New(target, *domain, *username, "", root)
		if err != nil {
			fail(err)
		}
		db, err := storage.Open(filepath.Join(cfg.ResultsRoot(), "enumeration.db"))
		if err == nil {
			db.SetAccount(storage.AccountName(cfg.Username, cfg.Domain))
		}
		if err != nil {
			fail(err)
		}
		defer db.Close()
		if err := db.UpsertTarget(ctx, cfg.Domain, cfg.Target); err != nil {
			fail(err)
		}
		assessmentID, err := db.TargetID(ctx, cfg.Domain, cfg.Target)
		if err != nil {
			fail(err)
		}
		removed, err := db.ResetDerivedState(ctx, assessmentID)
		if err != nil {
			fail(err)
		}
		fmt.Fprintf(os.Stdout, "Reset %d derived findings for %s; original artifacts were preserved.\n", removed, cfg.Domain)
		return
	}
	dependencyRegistry := dependencies.DefaultRegistry()
	dependencyReasons := make(map[string]string)
	for _, status := range dependencyRegistry.Check(ctx) {
		if !status.Available {
			dependencyReasons[string(status.ID)] = fmt.Sprintf("%s: %s", status.DisplayName, status.Detail)
			if status.Required && status.State == "missing" {
				fmt.Fprintf(os.Stderr, "[!] Missing dependency: %s\n", status.DisplayName)
			} else if status.Required {
				fmt.Fprintf(os.Stderr, "[!] Dependency check %s: %s\n", strings.ToUpper(status.State), status.DisplayName)
			}
			if status.Required {
				fmt.Fprintf(os.Stderr, "%s-dependent modules are unavailable: %s\nInstall dependencies with: ./install.sh\n", status.DisplayName, status.Detail)
			}
		}
	}
	if !passwordProvided && !hashProvided && !useKerberos && !useCertificate {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprintln(os.Stderr, "password input requires an interactive terminal")
			os.Exit(2)
		}
		var err error
		passwordValue, err = password.Prompt(os.Stdin, os.Stderr)
		if err != nil {
			if errors.Is(err, password.ErrCancelled) {
				fmt.Fprintln(os.Stderr, "password input cancelled")
				os.Exit(130)
			}
			fail(err)
		}
	}
	if passwordValue == "" && ntHash == "" && ccachePath == "" && !useCertificate {
		fail(errors.New("password cannot be empty"))
	}
	moduleOptions, err := config.ParseModuleOptions(moduleOptionsFlag)
	if err != nil {
		fail(err)
	}

	root, err := config.ProjectRoot()
	if err != nil {
		fail(err)
	}
	cfg, err := config.New(target, *domain, *username, passwordValue, root)
	if err != nil {
		fail(err)
	}
	cfg.NTHash = ntHash
	cfg.CCache = ccachePath
	cfg.InsecureSkipVerify = *insecureSkipVerify
	cfg.ModuleOptions = moduleOptions
	if *reanalyzeLatest {
		db, err := storage.Open(filepath.Join(cfg.ResultsRoot(), "enumeration.db"))
		if err == nil {
			db.SetAccount(storage.AccountName(cfg.Username, cfg.Domain))
		}
		if err != nil {
			fail(err)
		}
		defer db.Close()
		if err := db.UpsertTarget(ctx, cfg.Domain, cfg.Target); err != nil {
			fail(err)
		}
		assessmentID, err := db.TargetID(ctx, cfg.Domain, cfg.Target)
		if err != nil {
			fail(err)
		}
		manager := findingengine.NewManager(ctx, db)
		if err := manager.ReanalyzeLatestSupported(ctx, assessmentID); err != nil {
			manager.Close()
			fail(err)
		}
		wait, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err = manager.Wait(wait)
		cancel()
		manager.Close()
		if err != nil {
			fail(err)
		}
		fmt.Printf("Latest supported saved artifacts analyzed for %s.\n", cfg.Domain)
		return
	}
	if _, err := dependencies.ConfigureNetExecHome(); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v; NetExec keeps its default state directory\n", err)
	}
	if useCertificate {
		certipy := dependencies.DefaultRegistry().CheckOne(ctx, dependencies.Certipy)
		path := certipy.Detail
		if path == "" {
			path = certipy.FoundExecutable
		}
		if !certipy.Available || path == "" {
			fail(fmt.Errorf("--pfx needs Certipy for PKINIT: %s", certipy.Detail))
		}
		cache, err := kerberos.FromCertificate(ctx, path, *pfxFlag, *pfxPassFlag, cfg.Username, cfg.Domain, cfg.Target, filepath.Join(cfg.ResultsRoot(), ".kerberos"))
		if err != nil {
			fail(fmt.Errorf("certificate login: %w", err))
		}
		fmt.Fprintf(os.Stderr, "[i] Certificate: PKINIT TGT obtained (NT hash not requested); continuing as a Kerberos login\n")
		cfg.CCache = cache
	}
	if cfg.CCache != "" {
		session, err := kerberos.Prepare(ctx, cfg.CCache, cfg.Username, cfg.Domain, cfg.Target, filepath.Join(cfg.ResultsRoot(), ".kerberos"))
		if err != nil {
			fail(fmt.Errorf("Kerberos login: %w", err))
		}
		if err := session.Export(); err != nil {
			fail(err)
		}
		cfg.DCHost, cfg.Krb5Config = session.DCHost, session.Krb5Config
		fmt.Fprintf(os.Stderr, "[i] Kerberos: %s, TGT valid until %s, domain controller %s, configuration %s\n", session.Principal, session.Expires.Local().Format("2006-01-02 15:04"), session.DCHost, session.Krb5Config)
	}
	trustIn, trustOut := trustTerminal()
	ldapOptions := trustOptions(cfg, trustIn, trustOut)
	cfg.LDAPOptions = ldapOptions
	connection, err := preflight.Run(ctx, cfg, ldapOptions)
	if err != nil {
		fail(err)
	}
	identityNote := ""
	if name := connection.Identity.ServerName; name != "" && name != cfg.Target {
		identityNote = fmt.Sprintf(", certificate verified as %s", name)
	}
	if connection.Transport != ldaptransport.LDAP || connection.Insecure || identityNote != "" {
		note := ""
		if connection.Insecure {
			note = "; certificate verification skipped"
		}
		fmt.Fprintf(os.Stderr, "[i] LDAP bind over %s (%s)%s%s\n", connection.Transport, connection.Endpoint, identityNote, note)
	}
	db, err := storage.Open(filepath.Join(cfg.ResultsRoot(), "enumeration.db"))
	if err == nil {
		db.SetAccount(storage.AccountName(cfg.Username, cfg.Domain))
	}
	if err != nil {
		fail(err)
	}
	defer db.Close()
	if err := db.UpsertTarget(ctx, cfg.Domain, cfg.Target); err != nil {
		fail(err)
	}
	if term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Fprintln(os.Stdout, renderBanner(newCLITheme(os.Stdout), cliWidth(os.Stdout)))
	}
	if err := tui.Run(ctx, cfg, db, version, dependencyReasons); err != nil && !errors.Is(err, tui.ErrQuit) {
		fail(err)
	}
}

func resolveDCIP(canonical, deprecatedAlias string) (string, error) {
	if canonical != "" && deprecatedAlias != "" && canonical != deprecatedAlias {
		return "", errors.New("--dc-ip and deprecated --target cannot specify different values")
	}
	if canonical != "" {
		return canonical, nil
	}
	return deprecatedAlias, nil
}

// trustOptions builds the verification options for the LDAP preflight: the
// operator's explicit flag, plus the interactive certificate decision that lets
// an internal CA be approved for one run or remembered for this target.
//
// The decision handler is always installed. The approval store only controls
// whether a decision can be remembered, so a store that cannot be read or written
// must never remove the operator's ability to approve a certificate for the run.
func trustOptions(cfg config.Config, in io.Reader, out io.Writer) ldaptransport.Options {
	options := ldaptransport.Options{InsecureSkipVerify: cfg.InsecureSkipVerify}
	decider := &trust.Decider{In: in, Out: out}
	path, err := trust.DefaultPath()
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "[!] certificate approvals cannot be stored: %v; they can still be accepted for this run\n", err)
	default:
		store, loadErr := trust.Load(path)
		if loadErr != nil {
			fmt.Fprintf(os.Stderr, "[!] %v; a certificate can still be accepted for this run, but not remembered\n", loadErr)
		} else {
			decider.Store = store
		}
	}
	options.CertificateTrust = decider.Decide
	return options
}

// trustTerminal reports where the certificate decision is asked and answered.
//
// The question is for the operator, so it must not depend on standard input
// being the keyboard: a run that supplies the password as a flag and redirects
// its input would otherwise have nobody able to approve the certificate, and the
// connection would fail with a trust error instead of asking. When there is no
// terminal at all the decision stays fail-closed - a certificate is never
// accepted without a person saying so.
func trustTerminal() (io.Reader, io.Writer) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return os.Stdin, os.Stderr
	}
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return os.Stdin, os.Stderr
	}
	return terminal, terminal
}

func fail(err error) {
	theme := newCLITheme(os.Stderr)
	fmt.Fprintln(os.Stderr, cliError(theme, "pwnflow: "+err.Error()))
	os.Exit(1)
}
