package mtc

import (
	"bytes"
	"testing"
)

func TestTBSCertificateLogEntryTextualEncoding(t *testing.T) {
	// Minimal contents octets: an empty issuer Name SEQUENCE.
	contents := []byte{0x30, 0x00}
	exts := []MTCLogEntryExtension{{ExtensionType: 7, ExtensionData: []byte{1, 2}}}
	entry := MarshalTBSCertEntryWithExtensions(exts, contents)

	gotExts, typ, data, err := UnmarshalEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	if typ != EntryTypeTBSCert || !bytes.Equal(data, contents) ||
		len(gotExts) != 1 || gotExts[0].ExtensionType != 7 || !bytes.Equal(gotExts[0].ExtensionData, []byte{1, 2}) {
		t.Fatalf("UnmarshalEntry = %v, %d, %x", gotExts, typ, data)
	}

	// Section 5.2.2: the DER encoding includes the identifier and length
	// octets, unlike tbs_cert_entry_data.
	der := MarshalTBSCertificateLogEntry(data)
	if want := []byte{0x30, 0x02, 0x30, 0x00}; !bytes.Equal(der, want) {
		t.Fatalf("MarshalTBSCertificateLogEntry = %x, want %x", der, want)
	}
	parsed, err := ParseTBSCertificateLogEntry(der)
	if err != nil || !bytes.Equal(parsed, contents) {
		t.Fatalf("ParseTBSCertificateLogEntry = %x, %v", parsed, err)
	}

	if _, err := ParseTBSCertificateLogEntry(contents[:1]); err == nil {
		t.Error("ParseTBSCertificateLogEntry accepted truncated input")
	}
	if _, err := ParseTBSCertificateLogEntry(append(der, 0)); err == nil {
		t.Error("ParseTBSCertificateLogEntry accepted trailing data")
	}
	if _, _, _, err := UnmarshalEntry(append(MarshalNullEntry(), 0)); err == nil {
		t.Error("UnmarshalEntry accepted trailing data after null_entry")
	}
}
