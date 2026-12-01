package findings

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pwnflow/pwnflow/internal/storage"
)

// Job is the durable hand-off between execution and offline evidence analysis.
// ArtifactPath is captured after the module has finalized its run directory.
type Job struct {
	AssessmentID int64
	ExecutionID  int64
	SourceTool   string
	ArtifactPath string
	ObservedAt   time.Time
	Force        bool
}

type Manager struct {
	db        *storage.DB
	ctx       context.Context
	queue     chan queuedJob
	workers   sync.WaitGroup
	pending   sync.WaitGroup
	closeOnce sync.Once
}

// ReanalyzeLatest queues an existing execution's finalized artifact for an
// explicit offline parser retry. It never starts the associated module.
func (m *Manager) ReanalyzeLatest(ctx context.Context, assessmentID int64, sourceTool string) error {
	if m == nil || m.db == nil {
		return nil
	}
	executionID, err := m.db.LatestExecutionForTool(ctx, assessmentID, sourceTool)
	if err != nil {
		return err
	}
	output, err := m.db.ExecutionOutputPath(ctx, executionID)
	if err != nil {
		return err
	}
	artifact := DiscoverArtifact(sourceTool, output)
	if artifact == "" && strings.EqualFold(sourceTool, "PwnFlow / RustHound Analysis") {
		if info, statErr := os.Stat(output); statErr == nil && !info.IsDir() {
			artifact = output
		}
	}
	if artifact == "" {
		if err := m.db.MarkAnalysisUnsupportedForExecution(ctx, assessmentID, executionID, sourceTool, "no supported finalized artifact for the latest execution"); err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	return m.Submit(Job{AssessmentID: assessmentID, ExecutionID: executionID, SourceTool: sourceTool, ArtifactPath: artifact, ObservedAt: time.Now().UTC(), Force: true})
}

// ReanalyzeLatestSupported queues one latest finalized execution for each
// supported source. It is deliberately bounded to avoid reimporting the
// historical assessment tree after a findings reset.
func (m *Manager) ReanalyzeLatestSupported(ctx context.Context, assessmentID int64) error {
	if err := m.reanalyzeLatestNetExec(ctx, assessmentID); err != nil {
		return err
	}
	if err := m.reanalyzeEachExecution(ctx, assessmentID, "NetworkHound"); err != nil {
		return err
	}
	for _, source := range []string{"RustHound-CE", "Certipy", "RelayKing", "PXEThief", "PwnFlow / RustHound Analysis", DirectorySettingsTool, GPORegistryPoliciesTool, ServiceExposureTool, CredentialCorrelationTool, CredentialValidationTool, "SCCMhunter"} {
		if strings.EqualFold(source, "PwnFlow / RustHound Analysis") {
			if err := m.reanalyzeWritableObjects(ctx, assessmentID, source); err != nil {
				return err
			}
			continue
		}
		if err := m.ReanalyzeLatest(ctx, assessmentID, source); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return err
		}
	}
	return nil
}

// reanalyzeEachExecution resubmits every execution of a tool whose runs
// produce different artifacts, such as NetworkHound's topology and scope
// validation, each with the artifact discovered for that execution.
func (m *Manager) reanalyzeEachExecution(ctx context.Context, assessmentID int64, sourceTool string) error {
	executions, err := m.db.ExecutionsForTool(ctx, assessmentID, sourceTool)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, execution := range executions {
		artifact := DiscoverArtifact(sourceTool, execution.OutputPath)
		if artifact == "" || seen[artifact] {
			continue
		}
		seen[artifact] = true
		if err := m.Submit(Job{AssessmentID: assessmentID, ExecutionID: execution.ID, SourceTool: sourceTool, ArtifactPath: artifact, ObservedAt: time.Now().UTC(), Force: true}); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) reanalyzeWritableObjects(ctx context.Context, assessmentID int64, sourceTool string) error {
	executions, err := m.db.ExecutionsForTool(ctx, assessmentID, sourceTool)
	if err != nil {
		return err
	}
	for _, execution := range executions {
		if strings.TrimSpace(execution.OutputPath) == "" {
			continue
		}
		if info, statErr := os.Stat(execution.OutputPath); statErr != nil || info.IsDir() {
			continue
		}
		if err := m.Submit(Job{AssessmentID: assessmentID, ExecutionID: execution.ID, SourceTool: sourceTool, ArtifactPath: execution.OutputPath, ObservedAt: time.Now().UTC(), Force: true}); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) reanalyzeLatestNetExec(ctx context.Context, assessmentID int64) error {
	executions, err := m.db.ExecutionsForTool(ctx, assessmentID, "NetExec (nxc)")
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, execution := range executions {
		artifact := netExecArtifactForExecution(execution.ModuleName, execution.OutputPath)
		if artifact == "" || seen[artifact] {
			continue
		}
		seen[artifact] = true
		if err := m.Submit(Job{AssessmentID: assessmentID, ExecutionID: execution.ID, SourceTool: execution.Tool, ArtifactPath: artifact, ObservedAt: time.Now().UTC(), Force: true}); err != nil {
			return err
		}
	}
	return nil
}

func netExecArtifactForExecution(moduleName, outputPath string) string {
	name := strings.ToLower(moduleName)
	path := strings.ToLower(filepath.Clean(outputPath))
	switch {
	case strings.Contains(name, "authentication check"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "as-rep") && strings.Contains(path, "ldap_asreproast"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "kerberoast") && strings.Contains(path, "ldap_kerberoasting"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "user description") && strings.HasSuffix(path, "ldap_get_users_description.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "user info") && strings.HasSuffix(path, "ldap_get_users_info.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "password-not-required") && strings.HasSuffix(path, "ldap_password_not_required.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "password policy") && strings.HasSuffix(path, "ldap_password_policy.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "smb password policy") && strings.HasSuffix(path, "smb_password_policy.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "fine-grained password policy") && strings.HasSuffix(path, "ldap_fine_grained_password_policy.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "machine account quota") && strings.HasSuffix(path, "ldap_machine_account_quota.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.Contains(name, "gpp password") && strings.HasSuffix(path, "smb_gpp_password.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.HasSuffix(path, "smb_gpp_password.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case isNetExecLDAPObservationArtifact(path):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.HasSuffix(path, "smb_spooler.txt"), strings.HasSuffix(path, "smb_webdav.txt"):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case isNetExecSessionArtifact(path), isNetExecMSSQLArtifact(path):
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	case strings.HasSuffix(path, "smb_server_info.txt"), strings.HasSuffix(path, "smb_null_session.txt"):
		// The SMB host banner carries the null-session, guest and SMBv1 state.
		return DiscoverArtifact("NetExec (nxc)", outputPath)
	default:
		return ""
	}
}

// isNetExecLDAPObservationArtifact names the LDAP module outputs whose
// results AnalyzeNetExecLDAP reads.
func isNetExecLDAPObservationArtifact(path string) bool {
	switch strings.ToLower(filepath.Base(path)) {
	case "ldap_dns_nonsecure.txt", "ldap_obsolete.txt", "ldap_get_userpassword.txt", "ldap_get_unixuserpassword.txt":
		return true
	}
	return false
}

func isNetExecDomainPolicyArtifact(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return base == "ldap_password_policy.txt" || base == "ldap_machine_account_quota.txt" || base == "smb_password_policy.txt"
}

type queuedJob struct {
	job Job
	key string
}

func NewManager(ctx context.Context, db *storage.DB) *Manager {
	manager := &Manager{db: db, ctx: ctx, queue: make(chan queuedJob, 32)}
	manager.workers.Add(1)
	go manager.worker()
	manager.recoverPending()
	return manager
}

func (m *Manager) recoverPending() {
	jobs, err := m.db.ListPendingAnalysisJobs(m.ctx)
	if err != nil {
		return
	}
	for _, persisted := range jobs {
		artifact := persisted.ArtifactPath
		if artifact == "" {
			if output, outputErr := m.db.ExecutionOutputPath(m.ctx, persisted.ExecutionID); outputErr == nil {
				artifact = DiscoverArtifact(persisted.SourceTool, output)
			}
		}
		job := Job{AssessmentID: persisted.AssessmentID, ExecutionID: persisted.ExecutionID, SourceTool: persisted.SourceTool, ArtifactPath: artifact, ObservedAt: persisted.UpdatedAt}
		m.pending.Add(1)
		select {
		case m.queue <- queuedJob{job: job, key: persisted.JobKey}:
		case <-m.ctx.Done():
			m.pending.Done()
			return
		}
	}
}

func (m *Manager) Submit(job Job) error {
	if m == nil || m.db == nil {
		return nil
	}
	if job.ObservedAt.IsZero() {
		job.ObservedAt = time.Now().UTC()
	}
	key := jobKey(job)
	inserted, err := m.db.QueueAnalysis(m.ctx, key, job.AssessmentID, job.ExecutionID, job.SourceTool, job.ArtifactPath)
	if err != nil || (!inserted && !job.Force) {
		return err
	}
	if !inserted {
		if err := m.db.SetAnalysisStatus(m.ctx, key, storage.AnalysisPending, "", "queued for explicit reanalysis"); err != nil {
			return err
		}
	}
	m.pending.Add(1)
	select {
	case m.queue <- queuedJob{job: job, key: key}:
		return nil
	case <-m.ctx.Done():
		_ = m.db.SetAnalysisStatus(context.Background(), key, storage.AnalysisPending, "", "queued for a later run")
		m.pending.Done()
		return m.ctx.Err()
	}
}

func (m *Manager) Wait(ctx context.Context) error {
	if m == nil {
		return nil
	}
	done := make(chan struct{})
	go func() { m.pending.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() { m.pending.Wait(); close(m.queue) })
	m.workers.Wait()
}

// Summary is intentionally small enough for a status line; the Findings view
// remains the detailed, cached inspection surface.
func (m *Manager) Summary(ctx context.Context, assessmentID int64) (string, error) {
	if m == nil || m.db == nil {
		return "", nil
	}
	jobs, err := m.db.ListAnalysisJobs(ctx, assessmentID)
	if err != nil {
		return "", err
	}
	counts := map[string]int{}
	for _, job := range jobs {
		counts[job.Status]++
	}
	rows, err := m.db.ListFindings(ctx, assessmentID)
	if err != nil {
		return "", err
	}
	severity := map[string]int{}
	for _, row := range rows {
		severity[strings.ToLower(row.Severity)]++
	}
	return fmt.Sprintf("Findings: %d High · %d Medium · %d Informational (%d analyzed, %d pending)", severity["high"], severity["medium"], severity["informational"], counts[storage.AnalysisComplete], counts[storage.AnalysisPending]+counts[storage.AnalysisAnalyzing]), nil
}

func (m *Manager) worker() {
	defer m.workers.Done()
	for queued := range m.queue {
		m.analyze(queued)
		m.pending.Done()
	}
}

func (m *Manager) analyze(queued queuedJob) {
	job := queued.job
	_ = m.db.SetAnalysisStatus(context.Background(), queued.key, storage.AnalysisAnalyzing, "", "")
	var inputs []storage.FindingInput
	var err error
	switch strings.ToLower(job.SourceTool) {
	case "rusthound-ce", "rusthound":
		inputs, err = analyzeRustHoundJob(m.ctx, job)
	case "certipy":
		inputs, err = analyzeCertipyArtifact(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "relayking":
		inputs, err = AnalyzeRelayKing(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "pxethief":
		inputs, err = AnalyzePXEThief(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "netexec", "netexec (nxc)":
		lowerPath := strings.ToLower(job.ArtifactPath)
		authInputs, authErr := AnalyzeNetExecAuthentication(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		if authErr != nil {
			inputs, err = nil, authErr
			break
		}
		if isNetExecSessionArtifact(job.ArtifactPath) {
			// A fan-out output logs in to every SMB host; only administrative
			// access is worth a Finding per host, not each successful login.
			privileged := authInputs[:0]
			for _, input := range authInputs {
				if input.FindingType == "netexec_privileged_access" {
					privileged = append(privileged, input)
				}
			}
			authInputs = privileged
		}
		securityInputs, securityErr := AnalyzeNetExecSecurity(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		if securityErr != nil {
			inputs, err = nil, securityErr
			break
		}
		ldapInputs, ldapErr := AnalyzeNetExecLDAP(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		if ldapErr != nil {
			inputs, err = nil, ldapErr
			break
		}
		securityInputs = append(securityInputs, ldapInputs...)
		var policyInputs []storage.FindingInput
		if isNetExecDomainPolicyArtifact(job.ArtifactPath) {
			policyInputs, err = AnalyzeNetExecDomainPolicy(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
			if err != nil {
				inputs = nil
				break
			}
		}
		var parserInputs []storage.FindingInput
		if strings.Contains(lowerPath, "gpp_password") || strings.Contains(lowerPath, "gpp-password") {
			parserInputs, err = AnalyzeNetExecGPP(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		} else if strings.Contains(lowerPath, "kerberoast") || strings.Contains(lowerPath, "asreproast") {
			parserInputs, err = AnalyzeNetExecKerberos(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		} else if strings.HasSuffix(lowerPath, "smb_spooler.txt") || strings.HasSuffix(lowerPath, "smb_webdav.txt") {
			parserInputs, err = AnalyzeNetExecCoercion(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		} else if isNetExecMSSQLArtifact(job.ArtifactPath) {
			parserInputs, err = AnalyzeNetExecMSSQL(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		} else if strings.HasSuffix(lowerPath, "smb_null_session.txt") {
			parserInputs, err = AnalyzeNetExecNullSession(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		} else if isNetExecSessionArtifact(job.ArtifactPath) {
			parserInputs, err = AnalyzeNetExecSessions(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
		} else if strings.Contains(lowerPath, "get_users_info") || strings.Contains(lowerPath, "get_users_description") {
			parserInputs, err = AnalyzeNetExecCredentials(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
			if err == nil && isTrustedDomainNetExecArtifact(job.ArtifactPath) {
				// Accounts are named without their domain; a trusted domain's
				// Administrator must not merge with the assessed domain's.
				parserInputs, err = scopeNetExecLinesToDomain(job.ArtifactPath, parserInputs)
			}
		}
		inputs = append(authInputs, securityInputs...)
		inputs = append(inputs, policyInputs...)
		inputs = append(inputs, parserInputs...)
	case "ghostspn", "gpoparser", "mssqlrelay", "mssqlpwner", "ad gpo evidence":
		inputs, err = AnalyzeSpecialized(m.ctx, job.ArtifactPath, job.SourceTool, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "bloodyad":
		inputs, err = AnalyzeBloodyADWritable(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "masscan":
		inputs, err = AnalyzeMasscan(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "ad writable object assessment", "pwnflow / rusthound analysis":
		inputs, err = AnalyzeWritableObjectReport(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "pwnflow ftp probe":
		inputs, err = AnalyzeFTPAnonymous(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case strings.ToLower(ServiceExposureTool):
		inputs, err = AnalyzeServiceExposure(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case strings.ToLower(CredentialCorrelationTool):
		inputs, err = AnalyzeCredentialCorrelation(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case strings.ToLower(CredentialValidationTool):
		inputs, err = AnalyzeCredentialValidation(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "sccmhunter":
		artifact := job.ArtifactPath
		if !strings.EqualFold(filepath.Base(artifact), "find.db") {
			artifact = sccmHunterArtifact(job.ArtifactPath, job.ObservedAt)
		}
		inputs, err = AnalyzeSCCMHunter(m.ctx, artifact, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case "networkhound":
		artifact := job.ArtifactPath
		if !strings.HasSuffix(strings.ToLower(artifact), ".json") {
			artifact = networkHoundArtifact(job.ArtifactPath, job.ObservedAt)
		}
		if artifact == "" {
			err = fmt.Errorf("no NetworkHound artifact for %s", job.ArtifactPath)
			break
		}
		inputs, err = AnalyzeNetworkHound(m.ctx, artifact, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case strings.ToLower(GPORegistryPoliciesTool):
		inputs, err = AnalyzeGPORegistryPolicies(m.ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	case strings.ToLower(DirectorySettingsTool):
		artifact := directorySettingsArtifact(job.ArtifactPath)
		if artifact == "" {
			err = fmt.Errorf("no AD directory settings report beside %s", job.ArtifactPath)
			break
		}
		inputs, err = AnalyzeDirectorySettings(m.ctx, artifact, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	default:
		_ = m.db.SetAnalysisStatus(context.Background(), queued.key, storage.AnalysisNotSupport, "", "no evidence extractor for source tool")
		return
	}
	if err != nil {
		status := storage.AnalysisFailed
		if job.ArtifactPath == "" || err == context.Canceled || err == context.DeadlineExceeded {
			status = storage.AnalysisPartial
		}
		_ = m.db.SetAnalysisStatus(context.Background(), queued.key, status, ParserVersionFor(job.SourceTool), err.Error())
		return
	}
	for index, input := range inputs {
		if input.ArtifactPath == "" {
			_ = m.db.SetAnalysisStatus(context.Background(), queued.key, storage.AnalysisFailed, ParserVersionFor(job.SourceTool), fmt.Sprintf("finding producer %q emitted an empty artifact path at input %d", input.FindingType, index))
			return
		}
	}
	if err := m.db.IngestFindings(m.ctx, inputs); err != nil {
		_ = m.db.SetAnalysisStatus(context.Background(), queued.key, storage.AnalysisFailed, ParserVersionFor(job.SourceTool), err.Error())
		return
	}
	_ = m.db.SetAnalysisStatus(context.Background(), queued.key, storage.AnalysisComplete, ParserVersionFor(job.SourceTool), "")
}

func analyzeRustHoundJob(ctx context.Context, job Job) ([]storage.FindingInput, error) {
	if job.ArtifactPath == "" {
		return nil, fmt.Errorf("RustHound artifact directory not found")
	}
	inputs, rustReport, err := AnalyzeRustHound(ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	if err != nil {
		return nil, err
	}
	if _, groupInputs, groupErr := AnalyzeRustHoundGroups(ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt); groupErr == nil {
		inputs = append(inputs, groupInputs...)
	}
	resultsRoot := rustHoundResultsRoot(job.ArtifactPath)
	generalRoot := resultsRoot
	if generalRoot == "" {
		generalRoot = job.ArtifactPath
	}
	if rustReport.ACLs > 0 {
		generalReport := buildGeneralACLInventory(rustReport, job.ExecutionID, job.ArtifactPath, job.ObservedAt)
		reportPath, structuredPath, writeErr := WriteGeneralACLInventoryArtifacts(generalRoot, generalReport)
		if writeErr != nil {
			return nil, writeErr
		}
		inputs = append(inputs, generalACLInventoryInput(generalReport, job.AssessmentID, reportPath, structuredPath, job.ObservedAt))
	}
	protectedReport, protectedInput, protectedErr := AnalyzeProtectedAccounts(ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	if protectedErr == nil && protectedInput != nil {
		inputs = append(inputs, *protectedInput)
	}
	inventory, inventoryInputs, inventoryErr := AnalyzeRustHoundACLInventory(ctx, job.ArtifactPath, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	if inventoryErr != nil {
		return nil, inventoryErr
	}
	var tier0Input *storage.FindingInput
	var tierContextInputs []storage.FindingInput
	if protectedErr == nil {
		_, tier0Input, _ = AnalyzeTier0Context(ctx, job.ArtifactPath, inventory, protectedReport, job.AssessmentID, job.ExecutionID, job.ObservedAt)
	}
	if resultsRoot != "" {
		for tier := 1; tier <= 2; tier++ {
			report, tierInput, tierErr := AnalyzeTierContext(ctx, job.ArtifactPath, resultsRoot, inventory, job.AssessmentID, job.ExecutionID, tier, job.ObservedAt)
			if tierErr != nil || tierInput == nil {
				continue
			}
			reportPath, _, writeErr := WriteTierContextArtifacts(resultsRoot, report)
			if writeErr != nil {
				continue
			}
			tierInput.ArtifactPath = reportPath
			tierInput.ArtifactRef = "/"
			tierContextInputs = append(tierContextInputs, *tierInput)
		}
	}
	if inventoryInputs != nil {
		artifact := job.ArtifactPath
		if resultsRoot != "" {
			var writeErr error
			artifact, writeErr = WriteACLInventoryArtifact(resultsRoot, inventory)
			if writeErr != nil {
				return nil, writeErr
			}
		}
		if resultsRoot == "" {
			for index := range inventoryInputs {
				inventoryInputs[index].ArtifactPath = artifact
				inventoryInputs[index].ArtifactRef = "/"
			}
			inputs = append(inputs, inventoryInputs...)
			return inputs, nil
		}
		var writeErr error
		replicationReport, replicationInput := AnalyzeReplicationRights(inventory, job.AssessmentID, job.ObservedAt)
		var replicationArtifact string
		if replicationInput != nil {
			replicationArtifact, writeErr = WriteReplicationRightsArtifact(resultsRoot, replicationReport)
			if writeErr != nil {
				return nil, writeErr
			}
			if _, writeErr = WriteReplicationRightsReport(resultsRoot, replicationReport); writeErr != nil {
				return nil, writeErr
			}
		}
		gpoReport, gpoInput, analysisErr := AnalyzeGPOPrivilegeRelationships(inventory, job.AssessmentID, job.ObservedAt, resultsRoot)
		if analysisErr != nil {
			return nil, analysisErr
		}
		if gpoInput != nil {
			if _, writeErr = WriteGPOPrivilegeArtifacts(resultsRoot, gpoReport); writeErr != nil {
				return nil, writeErr
			}
			gpoReportPath, reportErr := WriteGPOPrivilegeReport(resultsRoot, gpoReport)
			if reportErr != nil {
				return nil, reportErr
			}
			gpoInput.ArtifactPath = gpoReportPath
			gpoInput.ArtifactRef = "/"
		}
		for index := range inventoryInputs {
			switch inventoryInputs[index].FindingType {
			case "ad_privileged_acl_evidence_inventory":
				inventoryInputs[index].ArtifactPath = artifact
				inventoryInputs[index].ArtifactRef = "/"
			case "ad_replication_rights_evidence_overview":
				if replicationArtifact != "" {
					inventoryInputs[index].ArtifactPath = replicationArtifact
					inventoryInputs[index].ArtifactRef = "/"
				}
			}
		}
		if gpoInput != nil {
			inventoryInputs = append(inventoryInputs, *gpoInput)
		}
		inputs = append(inputs, inventoryInputs...)
	}
	if tier0Input != nil {
		inputs = append(inputs, *tier0Input)
	}
	inputs = append(inputs, tierContextInputs...)
	return inputs, nil
}

func rustHoundResultsRoot(artifactPath string) string {
	clean := filepath.Clean(artifactPath)
	marker := string(filepath.Separator) + "Enumeration" + string(filepath.Separator) + "RustHoundCE" + string(filepath.Separator) + "artifacts"
	index := strings.Index(clean, marker)
	if index <= 0 {
		return ""
	}
	return clean[:index]
}

func ParserVersionFor(tool string) string {
	switch strings.ToLower(tool) {
	case "rusthound-ce", "rusthound":
		return ParserVersion
	case "certipy":
		return "certipy-v2"
	case "relayking":
		return "relayking-v1"
	case "pxethief":
		return PXEThiefParserVersion
	case "netexec", "netexec (nxc)":
		// NetExec jobs may include specialized artifact parsers selected by
		// artifact identity; the security parser remains the base version.
		return netExecSecurityParserVersion + "+" + netExecLDAPParserVersion + "+" + enumDetailParserVersion
	case "ghostspn", "gpoparser", "mssqlrelay", "mssqlpwner", "ad gpo evidence":
		return specializedParserVersion
	case "bloodyad":
		return enumDetailParserVersion
	case "masscan":
		return masscanParserVersion
	case strings.ToLower(DirectorySettingsTool):
		return directorySettingsParserVersion
	case strings.ToLower(GPORegistryPoliciesTool):
		return gpoRegistryParserVersion
	case "sccmhunter":
		return sccmHunterParserVersion
	case "networkhound":
		return networkHoundParserVersion
	case "ad writable object assessment", "pwnflow / rusthound analysis":
		return writableObjectsParserVersion
	case "pwnflow ftp probe":
		return ftpAnonymousParserVersion
	case strings.ToLower(ServiceExposureTool):
		return serviceExposureParserVersion
	case strings.ToLower(CredentialCorrelationTool), strings.ToLower(CredentialValidationTool):
		return credentialParserVersion
	default:
		return ""
	}
}

func jobKey(job Job) string {
	hash := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%d\x00%s\x00%s", job.AssessmentID, job.ExecutionID, job.SourceTool, job.ArtifactPath)))
	return "analysis:" + hex.EncodeToString(hash[:])
}

// DiscoverArtifact chooses only the newest run-scoped artifact. It never scans
// the whole historical results tree and therefore cannot re-analyze old runs as
// a side effect of a new execution.
// RustHound-CE trusted-domain runs: the log name and the run directory suffix
// (see the rusthound module's TrustedDomains).
const (
	rustHoundTrustedLogSuffix = "-trusts.log"
	rustHoundTrustedRunSuffix = "-trusts"
)

func DiscoverArtifact(tool, outputPath string) string {
	return discoverArtifact(tool, outputPath, time.Time{})
}

// DiscoverArtifactAt selects the run-scoped artifact whose collector
// directory timestamp is the latest one not later than the completed module
// time. This prevents a later historical RustHound directory from being
// associated with the current execution.
func DiscoverArtifactAt(tool, outputPath string, completedAt time.Time) string {
	return discoverArtifact(tool, outputPath, completedAt)
}

func discoverArtifact(tool, outputPath string, completedAt time.Time) string {
	if outputPath == "" {
		return ""
	}
	specializedTool := map[string]bool{"bloodyad": true, "ghostspn": true, "gpoparser": true, "mssqlrelay": true, "mssqlpwner": true, "ad gpo evidence": true, "masscan": true, "ad writable object assessment": true, "pwnflow ftp probe": true, strings.ToLower(ServiceExposureTool): true, strings.ToLower(CredentialCorrelationTool): true, strings.ToLower(CredentialValidationTool): true}
	if specializedTool[strings.ToLower(tool)] {
		if strings.EqualFold(tool, "AD GPO Evidence") {
			if info, err := os.Stat(outputPath); err == nil && info.Mode().IsRegular() {
				return filepath.Dir(outputPath)
			}
		}
		if strings.EqualFold(tool, "masscan") {
			if info, err := os.Stat(outputPath); err == nil && info.Mode().IsRegular() {
				return outputPath
			}
		}
		if info, err := os.Stat(outputPath); err == nil && info.Mode().IsRegular() {
			return outputPath
		}
	}
	if strings.EqualFold(tool, DirectorySettingsTool) {
		return directorySettingsArtifact(outputPath)
	}
	if strings.EqualFold(tool, GPORegistryPoliciesTool) {
		// The module's console log is the execution output; the analyzer
		// reads the document written next to it.
		candidate := filepath.Join(filepath.Dir(outputPath), "registry_policies.json")
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
		return ""
	}
	if strings.EqualFold(tool, "SCCMhunter") {
		return sccmHunterArtifact(outputPath, completedAt)
	}
	if strings.EqualFold(tool, "NetworkHound") {
		return networkHoundArtifact(outputPath, completedAt)
	}
	if strings.EqualFold(tool, "pxethief") {
		if info, err := os.Stat(outputPath); err == nil {
			if info.IsDir() || strings.EqualFold(filepath.Base(outputPath), "pxethief.log") || strings.EqualFold(filepath.Ext(outputPath), ".xml") || strings.HasSuffix(strings.ToLower(filepath.Base(outputPath)), ".boot.var") {
				return outputPath
			}
		}
	}
	if strings.EqualFold(tool, "netexec") || strings.EqualFold(tool, "netexec (nxc)") {
		baseName := strings.ToLower(filepath.Base(outputPath))
		lowerPath := strings.ToLower(filepath.Clean(outputPath))
		if info, err := os.Stat(outputPath); err == nil && info.Mode().IsRegular() &&
			(strings.Contains(lowerPath, string(filepath.Separator)+"ldap_asreproast"+string(filepath.Separator)) ||
				strings.Contains(lowerPath, string(filepath.Separator)+"ldap_kerberoasting"+string(filepath.Separator))) {
			name := "kerberoast.txt"
			if strings.Contains(lowerPath, string(filepath.Separator)+"ldap_asreproast"+string(filepath.Separator)) {
				name = "asreproast.txt"
			}
			if material := filepath.Join(filepath.Dir(outputPath), name); fileExists(material) {
				return material
			}
			return outputPath
		}
		if baseName == "kerberoast.txt" || baseName == "asreproast.txt" || baseName == "ldap_get_users_info.txt" || baseName == "ldap_get_users_description.txt" {
			if _, err := os.Stat(outputPath); err == nil {
				return outputPath
			}
		}
		// Every NetExec execution has a run-scoped transcript. Returning that
		// finalized file lets protocol-wide detectors inspect authentication
		// results without guessing a protocol-specific filename.
		if info, err := os.Stat(outputPath); err == nil && info.Mode().IsRegular() {
			return outputPath
		}
	}
	base := filepath.Join(filepath.Dir(outputPath), "artifacts")
	entries, err := os.ReadDir(base)
	if err != nil {
		return ""
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
	if strings.EqualFold(tool, "rusthound-ce") || strings.EqualFold(tool, "rusthound") {
		// The assessed domain's collection and the trusted-domain collection
		// share the artifact folder; their run directories are told apart by
		// the trusted run's suffix, not by time, since both can start within
		// the same second.
		trustedRun := strings.HasSuffix(strings.ToLower(filepath.Base(outputPath)), rustHoundTrustedLogSuffix)
		kept := entries[:0]
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), rustHoundTrustedRunSuffix) == trustedRun {
				kept = append(kept, entry)
			}
		}
		entries = kept
		if !completedAt.IsZero() {
			const layout = "20060102-150405"
			for _, entry := range entries {
				if !entry.IsDir() {
					continue
				}
				stamp, parseErr := time.ParseInLocation(layout, strings.TrimSuffix(entry.Name(), rustHoundTrustedRunSuffix), completedAt.Location())
				if parseErr == nil && !stamp.After(completedAt) {
					return filepath.Join(base, entry.Name())
				}
			}
		}
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(base, entry.Name())
		switch strings.ToLower(tool) {
		case "rusthound-ce", "rusthound":
			return dir
		case "certipy":
			return certipyArtifactForOutput(outputPath)
		case "relayking":
			if path := newestMatching(dir, "relayking-scan.json"); path != "" {
				return path
			}
		case "pxethief":
			if path := newestPXEArtifact(dir); path != "" {
				return dir
			}
		case "netexec", "netexec (nxc)":
			if path := newestMatching(dir, "kerberoast.txt"); path != "" {
				return path
			}
			if path := newestMatching(dir, "asreproast.txt"); path != "" {
				return path
			}
			if path := newestMatching(dir, "LDAP_get_users_info.txt"); path != "" {
				return path
			}
			if path := newestMatching(dir, "LDAP_get_users_description.txt"); path != "" {
				return path
			}
		}
	}
	return ""
}

// certipyArtifactForOutput selects the native report for the producing module
// and the execution that updated its terminal log. Certipy writes all module
// reports under one artifacts root, so choosing the newest JSON globally can
// associate a discovery execution with a later vulnerable-template report.
func certipyArtifactForOutput(outputPath string) string {
	baseName := strings.ToLower(filepath.Base(outputPath))
	if strings.TrimSuffix(baseName, filepath.Ext(baseName)) == certipyTrustedSlug {
		return certipyTrustedRunForOutput(outputPath)
	}
	if strings.HasSuffix(baseName, ".json") || strings.HasSuffix(baseName, ".txt") {
		if fileExists(outputPath) {
			return outputPath
		}
	}
	slug := strings.TrimSuffix(baseName, filepath.Ext(baseName))
	artifactRoot := filepath.Join(filepath.Dir(outputPath), "artifacts")
	entries, err := os.ReadDir(artifactRoot)
	if err != nil {
		return ""
	}
	outputInfo, _ := os.Stat(outputPath)
	var outputTime time.Time
	if outputInfo != nil {
		outputTime = outputInfo.ModTime()
	}
	bestPath := ""
	var bestDistance time.Duration
	var bestModTime time.Time
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(artifactRoot, entry.Name())
		for _, candidate := range []string{".json", ".txt"} {
			path := newestMatching(dir, "_"+slug+"_certipy"+candidate)
			if path == "" {
				continue
			}
			info, statErr := os.Stat(path)
			if statErr != nil {
				continue
			}
			modTime := info.ModTime()
			distance := time.Duration(0)
			if !outputTime.IsZero() {
				distance = outputTime.Sub(modTime)
				if distance < 0 {
					distance = -distance
				}
			}
			if bestPath == "" || distance < bestDistance || (distance == bestDistance && modTime.After(bestModTime)) {
				bestPath, bestDistance, bestModTime = path, distance, modTime
			}
		}
	}
	return bestPath
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func newestPXEArtifact(dir string) string {
	for _, name := range []string{"pxethief.log", "variables.xml"} {
		if path := newestMatching(dir, name); path != "" {
			return path
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".boot.var") {
			return filepath.Join(dir, entry.Name())
		}
	}
	return ""
}

func newestMatching(dir, suffix string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if !entries[i].IsDir() && strings.HasSuffix(strings.ToLower(entries[i].Name()), strings.ToLower(suffix)) {
			return filepath.Join(dir, entries[i].Name())
		}
	}
	return ""
}
