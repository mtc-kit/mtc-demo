package mtc

import (
	"crypto/sha256"
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// MTCLogEntryType identifies the type of a log entry.
type MTCLogEntryType uint16

const (
	// EntryTypeNull is a null entry that carries no information.
	EntryTypeNull MTCLogEntryType = 0
	// EntryTypeTBSCert is a TBSCertificateLogEntry.
	EntryTypeTBSCert MTCLogEntryType = 1
)

var (
	// OIDMTCProof is id-alg-mtcProof (1.3.6.1.5.5.7.6.67).
	OIDMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}
	// OIDRDNATrustAnchorID is id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3),
	// defined in Section 4.1 of draft-ietf-tls-trust-anchor-ids.
	OIDRDNATrustAnchorID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3}
	// OIDMTCCertificationAuthoritySHA256 is
	// id-pe-mtcCertificationAuthority-SHA256 (1.3.6.1.5.5.7.1.38).
	OIDMTCCertificationAuthoritySHA256 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}
)

// MTCLogEntryExtension represents a tag-length-value extension
// associated with a log entry (Section 5.2.1).
type MTCLogEntryExtension struct {
	ExtensionType uint16
	ExtensionData []byte
}

// MarshalExtensions serializes a list of extensions using the TLS
// presentation language as extensions<0..2^16-1>.
func MarshalExtensions(exts []MTCLogEntryExtension) []byte {
	var inner []byte
	for _, ext := range exts {
		inner = append(inner, byte(ext.ExtensionType>>8), byte(ext.ExtensionType))
		inner = append(inner, byte(len(ext.ExtensionData)>>8), byte(len(ext.ExtensionData)))
		inner = append(inner, ext.ExtensionData...)
	}
	// Prefix with 2-byte length.
	result := make([]byte, 2, 2+len(inner))
	result[0] = byte(len(inner) >> 8)
	result[1] = byte(len(inner))
	result = append(result, inner...)
	return result
}

// MarshalNullEntry returns the serialized form of a null_entry with
// empty extensions.
func MarshalNullEntry() []byte {
	return MarshalNullEntryWithExtensions(nil)
}

// MarshalNullEntryWithExtensions returns the serialized form of a
// null_entry with the given extensions.
func MarshalNullEntryWithExtensions(exts []MTCLogEntryExtension) []byte {
	b := MarshalExtensions(exts)
	b = append(b, byte(EntryTypeNull>>8), byte(EntryTypeNull))
	return b
}

// MarshalTBSCertEntry marshals a tbs_cert_entry from the DER-encoded
// contents of a TBSCertificateLogEntry. The contents parameter should
// be the concatenation of the DER encodings of each field (i.e., the
// contents octets of the SEQUENCE, excluding the SEQUENCE tag and length).
func MarshalTBSCertEntry(tbsCertLogEntryContents []byte) []byte {
	return MarshalTBSCertEntryWithExtensions(nil, tbsCertLogEntryContents)
}

// MarshalTBSCertEntryWithExtensions marshals a tbs_cert_entry with the
// given extensions.
func MarshalTBSCertEntryWithExtensions(exts []MTCLogEntryExtension, tbsCertLogEntryContents []byte) []byte {
	b := MarshalExtensions(exts)
	b = append(b, byte(EntryTypeTBSCert>>8), byte(EntryTypeTBSCert))
	b = append(b, tbsCertLogEntryContents...)
	return b
}

// BuildTBSCertificateLogEntry builds the contents octets of a
// TBSCertificateLogEntry from a TBSCertificate (as found in an X.509
// certificate). The issuer must be the log's trust anchor ID.
//
// The TBSCertificateLogEntry fields are:
//
//	version, issuer, validity, subject, subjectPublicKeyAlgorithm,
//	subjectPublicKeyInfoHash, issuerUniqueID, subjectUniqueID, extensions
//
// This function constructs the entry from the TBSCertificate by:
//   - Copying version, issuer, validity, subject
//   - Extracting the algorithm from subjectPublicKeyInfo
//   - Hashing the full subjectPublicKeyInfo
//   - Copying issuerUniqueID, subjectUniqueID, extensions if present
func BuildTBSCertificateLogEntry(tbsCert []byte) ([]byte, error) {
	input := cryptobyte.String(tbsCert)

	var tbs cryptobyte.String
	if !input.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid TBSCertificate: not a SEQUENCE")
	}

	b := cryptobyte.NewBuilder(nil)

	// version [0] EXPLICIT
	var version cryptobyte.String
	if !tbs.ReadOptionalASN1(&version, nil, cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, errors.New("invalid TBSCertificate: could not read version")
	}

	// Always write v3 version
	b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(v *cryptobyte.Builder) {
		v.AddASN1Int64(2) // v3
	})

	// serialNumber - skip (not in log entry)
	var serial cryptobyte.String
	if !tbs.ReadASN1(&serial, cbasn1.INTEGER) {
		return nil, errors.New("invalid TBSCertificate: could not read serialNumber")
	}

	// signature (algorithm in TBSCert) - skip
	var sigAlg cryptobyte.String
	if !tbs.ReadASN1(&sigAlg, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid TBSCertificate: could not read signature algorithm")
	}

	// issuer
	var issuerBytes cryptobyte.String
	if !tbs.ReadASN1Element(&issuerBytes, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid TBSCertificate: could not read issuer")
	}
	b.AddBytes(issuerBytes)

	// validity
	var validityBytes cryptobyte.String
	if !tbs.ReadASN1Element(&validityBytes, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid TBSCertificate: could not read validity")
	}
	b.AddBytes(validityBytes)

	// subject
	var subjectBytes cryptobyte.String
	if !tbs.ReadASN1Element(&subjectBytes, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid TBSCertificate: could not read subject")
	}
	b.AddBytes(subjectBytes)

	// subjectPublicKeyInfo
	var spkiElement cryptobyte.String
	if !tbs.ReadASN1Element(&spkiElement, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid TBSCertificate: could not read subjectPublicKeyInfo")
	}
	spkiBytes := []byte(spkiElement)

	// Extract algorithm from SPKI
	spki := cryptobyte.String(spkiBytes)
	var spkiSeq cryptobyte.String
	if !spki.ReadASN1(&spkiSeq, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid subjectPublicKeyInfo")
	}
	var algBytes cryptobyte.String
	if !spkiSeq.ReadASN1Element(&algBytes, cbasn1.SEQUENCE) {
		return nil, errors.New("invalid subjectPublicKeyInfo: could not read algorithm")
	}
	// subjectPublicKeyAlgorithm
	b.AddBytes(algBytes)

	// subjectPublicKeyInfoHash
	spkiHash := sha256.Sum256(spkiBytes)
	b.AddASN1OctetString(spkiHash[:])

	// Optional fields: issuerUniqueID [1], subjectUniqueID [2], extensions [3]
	// These are context-specific tagged.
	var issuerUID cryptobyte.String
	var hasIssuerUID bool
	if !tbs.ReadOptionalASN1(&issuerUID, &hasIssuerUID, cbasn1.Tag(1).ContextSpecific()) {
		return nil, errors.New("invalid TBSCertificate: could not read issuerUniqueID")
	}
	if hasIssuerUID {
		b.AddASN1(cbasn1.Tag(1).ContextSpecific(), func(child *cryptobyte.Builder) {
			child.AddBytes(issuerUID)
		})
	}

	var subjectUID cryptobyte.String
	var hasSubjectUID bool
	if !tbs.ReadOptionalASN1(&subjectUID, &hasSubjectUID, cbasn1.Tag(2).ContextSpecific()) {
		return nil, errors.New("invalid TBSCertificate: could not read subjectUniqueID")
	}
	if hasSubjectUID {
		b.AddASN1(cbasn1.Tag(2).ContextSpecific(), func(child *cryptobyte.Builder) {
			child.AddBytes(subjectUID)
		})
	}

	var extensions cryptobyte.String
	var hasExtensions bool
	if !tbs.ReadOptionalASN1(&extensions, &hasExtensions, cbasn1.Tag(3).Constructed().ContextSpecific()) {
		return nil, errors.New("invalid TBSCertificate: could not read extensions")
	}
	if hasExtensions {
		b.AddASN1(cbasn1.Tag(3).Constructed().ContextSpecific(), func(child *cryptobyte.Builder) {
			child.AddBytes(extensions)
		})
	}

	return b.Bytes()
}

// UnmarshalEntry parses a serialized MTCLogEntry into its extensions,
// type, and type-specific data. For tbs_cert_entry, data is
// tbs_cert_entry_data: the contents octets of the TBSCertificateLogEntry.
func UnmarshalEntry(entry []byte) (exts []MTCLogEntryExtension, typ MTCLogEntryType, data []byte, err error) {
	s := cryptobyte.String(entry)
	var extBytes cryptobyte.String
	var rawType uint16
	if !s.ReadUint16LengthPrefixed(&extBytes) || !s.ReadUint16(&rawType) {
		return nil, 0, nil, errors.New("invalid MTCLogEntry: truncated")
	}
	for !extBytes.Empty() {
		var ext MTCLogEntryExtension
		var extData cryptobyte.String
		if !extBytes.ReadUint16(&ext.ExtensionType) || !extBytes.ReadUint16LengthPrefixed(&extData) {
			return nil, 0, nil, errors.New("invalid MTCLogEntry: malformed extensions")
		}
		ext.ExtensionData = []byte(extData)
		exts = append(exts, ext)
	}
	typ = MTCLogEntryType(rawType)
	if typ == EntryTypeNull && !s.Empty() {
		return nil, 0, nil, errors.New("invalid MTCLogEntry: trailing data after null_entry")
	}
	return exts, typ, []byte(s), nil
}

// PEMTypeTBSCertificateLogEntry is the RFC 7468 label for a DER-encoded
// TBSCertificateLogEntry (Section 5.2.2).
const PEMTypeTBSCertificateLogEntry = "TBS CERTIFICATE LOG ENTRY"

// MarshalTBSCertificateLogEntry returns the DER encoding of a
// TBSCertificateLogEntry, given its contents octets (tbs_cert_entry_data).
// Unlike tbs_cert_entry_data, the result includes the SEQUENCE identifier
// and length octets, as required by the textual encoding (Section 5.2.2).
func MarshalTBSCertificateLogEntry(tbsCertLogEntryContents []byte) []byte {
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(child *cryptobyte.Builder) {
		child.AddBytes(tbsCertLogEntryContents)
	})
	return b.BytesOrPanic()
}

// ParseTBSCertificateLogEntry parses a DER-encoded TBSCertificateLogEntry
// (e.g. from a TBS CERTIFICATE LOG ENTRY PEM block) and returns its
// contents octets, suitable for MarshalTBSCertEntry.
func ParseTBSCertificateLogEntry(der []byte) ([]byte, error) {
	s := cryptobyte.String(der)
	var contents cryptobyte.String
	if !s.ReadASN1(&contents, cbasn1.SEQUENCE) || !s.Empty() {
		return nil, errors.New("invalid TBSCertificateLogEntry: not a single DER SEQUENCE")
	}
	return []byte(contents), nil
}

// HashEntry computes the Merkle leaf hash of a serialized MTCLogEntry.
func HashEntry(entry []byte) HashValue {
	return HashLeaf(entry)
}
