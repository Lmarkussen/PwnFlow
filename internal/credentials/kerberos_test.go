package credentials

import (
	"context"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const testRealm = "CORP.EXAMPLE"

// fakeKDC simulates a domain controller's KDC for one account: it asks for
// pre-authentication with ETYPE-INFO2, checks the encrypted timestamp with
// the account's real key and answers like Active Directory. It counts the
// encrypted pre-authentications it receives, which is what lockout counts.
type fakeKDC struct {
	t          *testing.T
	user       string
	password   string
	etype      int32
	noPreauth  bool
	success    int32 // 0: AS-REP; otherwise this KRB error after a right key
	firstError int32 // non-zero: answered to the first request
	requests   int
	preauths   int
}

func (k *fakeKDC) key(etype int32) types.EncryptionKey {
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, k.user)
	salt := types.PADataSequence{k.etypeInfo(etype)}
	key, _, err := crypto.GetKeyFromPassword(k.password, cname, testRealm, etype, salt)
	if err != nil {
		k.t.Fatal(err)
	}
	return key
}

func (k *fakeKDC) etypeInfo(etype int32) types.PAData {
	info, err := asn1.Marshal(types.ETypeInfo2{{EType: etype, Salt: testRealm + k.user}})
	if err != nil {
		k.t.Fatal(err)
	}
	return types.PAData{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}
}

func (k *fakeKDC) krbError(code int32, edata []byte) []byte {
	e := messages.NewKRBError(types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", testRealm}}, testRealm, code, "")
	e.EData = edata
	b, err := e.Marshal()
	if err != nil {
		k.t.Fatal(err)
	}
	return b
}

func (k *fakeKDC) asRep(key types.EncryptionKey) []byte {
	enc, err := crypto.GetEncryptedData([]byte("enc-part"), key, keyusage.AS_REP_ENCPART, 0)
	if err != nil {
		k.t.Fatal(err)
	}
	ticketEnc, _ := crypto.GetEncryptedData([]byte("ticket"), key, keyusage.KDC_REP_TICKET, 0)
	rep := messages.ASRep{KDCRepFields: messages.KDCRepFields{
		PVNO: 5, MsgType: msgtype.KRB_AS_REP, CRealm: testRealm,
		CName:   types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, k.user),
		Ticket:  messages.Ticket{TktVNO: 5, Realm: testRealm, SName: types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", testRealm}}, EncPart: ticketEnc},
		EncPart: enc,
	}}
	b, err := rep.Marshal()
	if err != nil {
		k.t.Fatal(err)
	}
	return b
}

func (k *fakeKDC) exchange(_ context.Context, raw []byte) ([]byte, error) {
	k.requests++
	var request messages.ASReq
	if err := request.Unmarshal(raw); err != nil {
		k.t.Fatalf("KDC received an unreadable AS-REQ: %v", err)
	}
	if k.requests == 1 && k.firstError != 0 {
		return k.krbError(k.firstError, nil), nil
	}
	offered := false
	for _, etype := range request.ReqBody.EType {
		if etype == k.etype {
			offered = true
		}
	}
	if !offered {
		return k.krbError(errorcode.KDC_ERR_ETYPE_NOSUPP, nil), nil
	}
	if k.noPreauth {
		return k.asRep(k.key(k.etype)), nil
	}
	for _, pa := range request.PAData {
		if pa.PADataType != patype.PA_ENC_TIMESTAMP {
			continue
		}
		k.preauths++
		var encrypted types.EncryptedData
		if err := encrypted.Unmarshal(pa.PADataValue); err != nil {
			k.t.Fatalf("unreadable PA-ENC-TIMESTAMP: %v", err)
		}
		if _, err := crypto.DecryptEncPart(encrypted, k.key(k.etype), keyusage.AS_REQ_PA_ENC_TIMESTAMP); err != nil {
			return k.krbError(errorcode.KDC_ERR_PREAUTH_FAILED, nil), nil
		}
		if k.success != 0 {
			return k.krbError(k.success, nil), nil
		}
		return k.asRep(k.key(k.etype)), nil
	}
	edata, err := asn1.Marshal(types.PADataSequence{k.etypeInfo(k.etype)})
	if err != nil {
		k.t.Fatal(err)
	}
	return k.krbError(errorcode.KDC_ERR_PREAUTH_REQUIRED, edata), nil
}

func check(kdc *fakeKDC, record Record) KerberosCheck {
	return checkKerberos(context.Background(), testRealm, record, kdc.exchange)
}

func TestKerberosCheckRightPasswordGetsATicketWithOnePreauthentication(t *testing.T) {
	kdc := &fakeKDC{t: t, user: "alice", password: "Correct#1", etype: etypeID.AES256_CTS_HMAC_SHA1_96}
	result := check(kdc, Record{Kind: KindPassword, User: "alice", Secret: "Correct#1"})
	if result.Outcome != OutcomeValid || !result.Sent || kdc.preauths != 1 || kdc.requests != 2 {
		t.Fatalf("result = %+v, requests %d, preauths %d", result, kdc.requests, kdc.preauths)
	}
}

func TestKerberosCheckWrongPasswordCostsExactlyOneFailedPreauthentication(t *testing.T) {
	kdc := &fakeKDC{t: t, user: "alice", password: "Correct#1", etype: etypeID.AES256_CTS_HMAC_SHA1_96}
	result := check(kdc, Record{Kind: KindPassword, User: "alice", Secret: "Wrong#1"})
	if result.Outcome != OutcomeInvalid || !result.Sent || kdc.preauths != 1 || kdc.requests != 2 {
		t.Fatalf("result = %+v, requests %d, preauths %d (a retry would double the lockout count)", result, kdc.requests, kdc.preauths)
	}
}

func TestKerberosCheckNTHashUsesRC4Key(t *testing.T) {
	kdc := &fakeKDC{t: t, user: "bob", password: "Hash me", etype: etypeID.RC4_HMAC}
	if result := check(kdc, Record{Kind: KindNTHash, User: "bob", Secret: NTHash("Hash me")}); result.Outcome != OutcomeValid {
		t.Fatalf("right hash = %+v", result)
	}
	kdc = &fakeKDC{t: t, user: "bob", password: "Hash me", etype: etypeID.RC4_HMAC}
	if result := check(kdc, Record{Kind: KindNTHash, User: "bob", Secret: NTHash("other")}); result.Outcome != OutcomeInvalid || kdc.preauths != 1 {
		t.Fatalf("wrong hash = %+v", result)
	}
}

func TestKerberosCheckNTHashWithoutRC4IsNotTestedAndNothingCounts(t *testing.T) {
	kdc := &fakeKDC{t: t, user: "bob", password: "x", etype: etypeID.AES256_CTS_HMAC_SHA1_96}
	result := check(kdc, Record{Kind: KindNTHash, User: "bob", Secret: NTHash("x")})
	if result.Outcome != OutcomeUnsupported || result.Sent || kdc.preauths != 0 {
		t.Fatalf("result = %+v, preauths %d", result, kdc.preauths)
	}
}

func TestKerberosCheckReportsExpiredPasswordAsValid(t *testing.T) {
	kdc := &fakeKDC{t: t, user: "carol", password: "Old#Pass1", etype: etypeID.AES256_CTS_HMAC_SHA1_96, success: errorcode.KDC_ERR_KEY_EXPIRED}
	if result := check(kdc, Record{Kind: KindPassword, User: "carol", Secret: "Old#Pass1"}); result.Outcome != OutcomeValidExpired {
		t.Fatalf("result = %+v", result)
	}
}

func TestKerberosCheckDisabledAccountSendsNoSecret(t *testing.T) {
	kdc := &fakeKDC{t: t, user: "dave", password: "x", etype: etypeID.AES256_CTS_HMAC_SHA1_96, firstError: errorcode.KDC_ERR_CLIENT_REVOKED}
	result := check(kdc, Record{Kind: KindPassword, User: "dave", Secret: "x"})
	if result.Outcome != OutcomeLocked || result.Sent || kdc.requests != 1 {
		t.Fatalf("result = %+v, requests %d", result, kdc.requests)
	}
}

func TestKerberosCheckAccountWithoutPreauthenticationIsCheckedOffline(t *testing.T) {
	kdc := &fakeKDC{t: t, user: "erin", password: "Right1", etype: etypeID.AES256_CTS_HMAC_SHA1_96, noPreauth: true}
	if result := check(kdc, Record{Kind: KindPassword, User: "erin", Secret: "Right1"}); result.Outcome != OutcomeValid || result.Sent {
		t.Fatalf("right = %+v", result)
	}
	kdc = &fakeKDC{t: t, user: "erin", password: "Right1", etype: etypeID.AES256_CTS_HMAC_SHA1_96, noPreauth: true}
	if result := check(kdc, Record{Kind: KindPassword, User: "erin", Secret: "Wrong"}); result.Outcome != OutcomeInvalid || result.Sent || kdc.requests != 1 {
		t.Fatalf("wrong = %+v, requests %d", result, kdc.requests)
	}
}

func TestKerberosCheckUnreachableKDC(t *testing.T) {
	result := CheckKerberos(context.Background(), "192.0.2.1", testRealm, Record{Kind: KindPassword, User: "x", Secret: "y"}, 50*time.Millisecond)
	if result.Outcome != OutcomeError || result.Sent {
		t.Fatalf("result = %+v", result)
	}
}
