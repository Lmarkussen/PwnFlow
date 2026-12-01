package credentials

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// KerberosCheck is the outcome of one pre-authentication attempt.
type KerberosCheck struct {
	Outcome string
	Reason  string
	// Sent is true when encrypted pre-authentication (the part a wrong
	// secret counts against) reached the KDC. The first, unauthenticated
	// request only asks for the salt and never counts.
	Sent bool
}

// kdcExchanger sends one Kerberos message to a KDC and returns the reply.
type kdcExchanger func(ctx context.Context, request []byte) ([]byte, error)

// CheckKerberos asks the KDC at address whether the record's secret is the
// account's current one, with at most ONE encrypted pre-authentication: an
// unauthenticated AS-REQ first, which the KDC answers with the salt and
// supported encryption types (or, for an account without pre-authentication,
// a reply the secret must decrypt), then a single AS-REQ with an encrypted
// timestamp. The ticket a successful login yields is discarded.
func CheckKerberos(ctx context.Context, address, realm string, record Record, timeout time.Duration) KerberosCheck {
	return checkKerberos(ctx, realm, record, tcpExchanger(address, timeout))
}

func checkKerberos(ctx context.Context, realm string, record Record, exchange kdcExchanger) KerberosCheck {
	realm = strings.ToUpper(realm)
	etypes, err := requestedETypes(record.Kind)
	if err != nil {
		return KerberosCheck{Outcome: OutcomeUnsupported, Reason: err.Error()}
	}
	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = realm
	cfg.LibDefaults.DefaultTktEnctypeIDs = etypes
	cfg.LibDefaults.NoAddresses = true
	cfg.LibDefaults.Forwardable = false
	cfg.LibDefaults.Proxiable = false
	cfg.LibDefaults.RenewLifetime = 0
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, record.User)
	request, err := messages.NewASReqForTGT(realm, cfg, cname)
	if err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "build AS-REQ: " + err.Error()}
	}
	// PA-PAC-REQUEST is left out: no ticket is used, so none needs a PAC.
	raw, err := request.Marshal()
	if err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "encode AS-REQ: " + err.Error()}
	}
	reply, err := exchange(ctx, raw)
	if err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "KDC unreachable: " + err.Error()}
	}
	var krbErr messages.KRBError
	if krbErr.Unmarshal(reply) != nil {
		// No pre-authentication required: the reply's encrypted part tells
		// whether the secret is right, and nothing was counted.
		return decryptASRep(reply, record, cname, realm)
	}
	if krbErr.ErrorCode != errorcode.KDC_ERR_PREAUTH_REQUIRED {
		return interpretKRBError(krbErr, false)
	}
	var padata types.PADataSequence
	if err := padata.Unmarshal(krbErr.EData); err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "KDC sent no usable pre-authentication data: " + err.Error()}
	}
	key, kvno, reason := keyFor(record, cname, realm, padata, etypes)
	if reason != "" {
		return KerberosCheck{Outcome: OutcomeUnsupported, Reason: reason}
	}
	timestamp, err := types.GetPAEncTSEncAsnMarshalled()
	if err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: err.Error()}
	}
	encrypted, err := crypto.GetEncryptedData(timestamp, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP, kvno)
	if err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "encrypt pre-authentication: " + err.Error()}
	}
	value, err := encrypted.Marshal()
	if err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: err.Error()}
	}
	request.PAData = append(request.PAData, types.PAData{PADataType: patype.PA_ENC_TIMESTAMP, PADataValue: value})
	if raw, err = request.Marshal(); err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: err.Error()}
	}
	reply, err = exchange(ctx, raw)
	if err != nil {
		// The request may or may not have reached the KDC.
		return KerberosCheck{Outcome: OutcomeError, Reason: "no reply to pre-authentication: " + err.Error(), Sent: true}
	}
	if krbErr.Unmarshal(reply) == nil {
		return interpretKRBError(krbErr, true)
	}
	var rep messages.ASRep
	if err := rep.Unmarshal(reply); err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "unreadable KDC reply: " + err.Error(), Sent: true}
	}
	if _, err := crypto.DecryptEncPart(rep.EncPart, key, keyusage.AS_REP_ENCPART); err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "the KDC accepted the pre-authentication but its reply did not decrypt", Sent: true}
	}
	return KerberosCheck{Outcome: OutcomeValid, Reason: "the KDC issued a ticket-granting ticket", Sent: true}
}

func requestedETypes(kind Kind) ([]int32, error) {
	switch kind {
	case KindPassword:
		return []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC}, nil
	case KindNTHash:
		return []int32{etypeID.RC4_HMAC}, nil
	case KindAES256:
		return []int32{etypeID.AES256_CTS_HMAC_SHA1_96}, nil
	case KindAES128:
		return []int32{etypeID.AES128_CTS_HMAC_SHA1_96}, nil
	}
	return nil, fmt.Errorf("Kerberos cannot test a %s", kind.Label())
}

// keyFor derives the key for the encryption type the KDC chose.
func keyFor(record Record, cname types.PrincipalName, realm string, padata types.PADataSequence, requested []int32) (types.EncryptionKey, int, string) {
	chosen := int32(0)
	for _, pa := range padata {
		if pa.PADataType != patype.PA_ETYPE_INFO2 {
			continue
		}
		info, err := pa.GetETypeInfo2()
		if err != nil {
			continue
		}
		for _, entry := range info {
			if containsEType(requested, entry.EType) {
				chosen = entry.EType
				break
			}
		}
	}
	if chosen == 0 {
		chosen = requested[0]
	}
	switch record.Kind {
	case KindPassword:
		key, _, err := crypto.GetKeyFromPassword(record.Secret, cname, realm, chosen, padata)
		if err != nil {
			return types.EncryptionKey{}, 0, "derive the key: " + err.Error()
		}
		return key, 0, ""
	default:
		value, err := hex.DecodeString(record.Secret)
		if err != nil {
			return types.EncryptionKey{}, 0, "the stored key is not hex"
		}
		if !containsEType(requested, chosen) {
			return types.EncryptionKey{}, 0, "the KDC does not offer the key's encryption type for this account"
		}
		return types.EncryptionKey{KeyType: chosen, KeyValue: value}, 0, ""
	}
}

func containsEType(list []int32, value int32) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// decryptASRep handles an account that does not require pre-authentication.
func decryptASRep(reply []byte, record Record, cname types.PrincipalName, realm string) KerberosCheck {
	var rep messages.ASRep
	if err := rep.Unmarshal(reply); err != nil {
		return KerberosCheck{Outcome: OutcomeError, Reason: "unreadable KDC reply: " + err.Error()}
	}
	var key types.EncryptionKey
	switch record.Kind {
	case KindPassword:
		derived, _, err := crypto.GetKeyFromPassword(record.Secret, cname, realm, rep.EncPart.EType, rep.PAData)
		if err != nil {
			return KerberosCheck{Outcome: OutcomeUnsupported, Reason: "derive the key: " + err.Error()}
		}
		key = derived
	default:
		value, _ := hex.DecodeString(record.Secret)
		want := map[Kind]int32{KindNTHash: etypeID.RC4_HMAC, KindAES256: etypeID.AES256_CTS_HMAC_SHA1_96, KindAES128: etypeID.AES128_CTS_HMAC_SHA1_96}[record.Kind]
		if rep.EncPart.EType != want {
			return KerberosCheck{Outcome: OutcomeUnsupported, Reason: "the KDC answered with another encryption type"}
		}
		key = types.EncryptionKey{KeyType: want, KeyValue: value}
	}
	if _, err := crypto.DecryptEncPart(rep.EncPart, key, keyusage.AS_REP_ENCPART); err != nil {
		return KerberosCheck{Outcome: OutcomeInvalid, Reason: "the account does not require pre-authentication and the secret does not decrypt its AS-REP (nothing was counted)"}
	}
	return KerberosCheck{Outcome: OutcomeValid, Reason: "the account does not require pre-authentication; the secret decrypts its AS-REP"}
}

func interpretKRBError(e messages.KRBError, sent bool) KerberosCheck {
	check := KerberosCheck{Sent: sent}
	switch e.ErrorCode {
	case errorcode.KDC_ERR_PREAUTH_FAILED:
		check.Outcome, check.Reason = OutcomeInvalid, "the KDC rejected the pre-authentication (wrong secret)"
	case errorcode.KDC_ERR_KEY_EXPIRED:
		check.Outcome, check.Reason = OutcomeValidExpired, "the secret is right but the password has expired and must be changed"
	case errorcode.KDC_ERR_CLIENT_REVOKED:
		check.Outcome, check.Reason = OutcomeLocked, "the account is disabled, locked out or expired"
	case errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN:
		check.Outcome, check.Reason = OutcomeUnknownPrincipal, "the KDC does not know the account"
	case errorcode.KDC_ERR_ETYPE_NOSUPP:
		check.Outcome, check.Reason = OutcomeUnsupported, "the KDC refuses the encryption type (RC4 disabled, or the account has no key of that type)"
	case errorcode.KRB_AP_ERR_SKEW:
		check.Outcome, check.Reason = OutcomeError, "clock skew with the KDC is too large; synchronise the clock (for example ntpdate <DC>) and retry"
	case errorcode.KDC_ERR_POLICY:
		check.Outcome, check.Reason = OutcomeError, "the KDC's policy refused the logon (logon hours, workstation restriction or smart card required)"
	default:
		check.Outcome, check.Reason = OutcomeError, strings.TrimSpace(errorcode.Lookup(e.ErrorCode))
	}
	return check
}

// tcpExchanger sends a message over Kerberos TCP framing (RFC 4120 7.2.2).
func tcpExchanger(address string, timeout time.Duration) kdcExchanger {
	return func(ctx context.Context, request []byte) ([]byte, error) {
		dialer := net.Dialer{Timeout: timeout}
		connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address, "88"))
		if err != nil {
			return nil, err
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(timeout))
		frame := make([]byte, 4+len(request))
		binary.BigEndian.PutUint32(frame, uint32(len(request)))
		copy(frame[4:], request)
		if _, err := connection.Write(frame); err != nil {
			return nil, err
		}
		header := make([]byte, 4)
		if _, err := io.ReadFull(connection, header); err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint32(header)
		if size == 0 || size > 1<<20 {
			return nil, errors.New("KDC reply has an invalid length")
		}
		reply := make([]byte, size)
		if _, err := io.ReadFull(connection, reply); err != nil {
			return nil, err
		}
		return reply, nil
	}
}
