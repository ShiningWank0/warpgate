"""Tests of the rule in recording_crypto_names.py: every way of naming an
`age` API other than the allowed ones is reported; the allowed ones, other
crates and test code are not.

Usage: python3 -m unittest discover -s security -p 'test_recording_crypto_names.py'
"""

import tempfile
import unittest
from pathlib import Path

import recording_crypto_names as rule


def reasons(source: str) -> list[str]:
    found, _ = rule.check_source(source, "x.rs")
    return [f.reason for f in found]


class SourceRule(unittest.TestCase):
    def test_reports_each_other_api(self):
        violations = {
            "scrypt": "fn f() { age::scrypt::Recipient::new(p); }",
            "x25519 identity": "fn f() { age::x25519::Identity::generate(); }",
            "x25519 module": "use age::x25519;\nfn f() { x25519::Identity::generate(); }",
            "x25519 glob": "use age::x25519::*;",
            "pq": "fn f() { age::pq::Recipient::from_str(s); }",
            "pq identity": "fn f() { age::pq::Identity::generate(); }",
            "tag": "fn f() { age::tag::Recipient::from_str(s); }",
            "tagpq": "use age::tagpq::Recipient;",
            "ssh": "fn f() { age::ssh::Recipient::from_str(s); }",
            "plugin": "use age::plugin::RecipientPluginV1;",
            "armor": "use age::armor::ArmoredWriter;",
            "decryptor": "fn f() { age::Decryptor::new(r); }",
            "identity trait": "fn f(i: &dyn age::Identity) {}",
            "simple encrypt": "fn f() { age::encrypt(r, b); }",
            "passphrase path": "fn f() { age::Encryptor::with_user_passphrase(p); }",
            "passphrase via import": "use age::Encryptor;\nfn f() { Encryptor::with_user_passphrase(p); }",
            "grouped": "use age::{pq, x25519};",
            "nested group": "use age::{Encryptor, x25519::{Recipient, Identity}};",
            "module import": "use age::scrypt;\nfn f() { scrypt::Recipient::new(p); }",
            "glob": "use age::*;",
            "leading colons": "fn f() { ::age::x25519::Identity::generate(); }",
            "renamed item": "use age::Encryptor as E;",
            "renamed crate": "use age as a;\nfn f() { a::x25519::Identity::generate(); }",
            "extern crate": "extern crate age as a;",
            "spaced path": "fn f() { age :: scrypt :: Recipient :: new(p); }",
        }
        for name, source in violations.items():
            with self.subTest(name):
                self.assertTrue(reasons(source), f"{name} was not reported")

    def test_allows_the_encryption_path_and_unrelated_code(self):
        allowed = {
            "recipient": "fn f(s: &str) { age::x25519::Recipient::from_str(s); }",
            "field": "struct K { recipient: age::x25519::Recipient }",
            "import": "use age::x25519::Recipient;",
            "encryptor": "fn f() { age::Encryptor::with_recipients(r).unwrap().wrap_output(w); }",
            "trait object": "fn f(k: &K) -> &dyn age::Recipient { &k.recipient }",
            "stream": "struct S { writer: age::stream::StreamWriter<P> }",
            "error": "fn f() -> Result<(), age::EncryptError> { Ok(()) }",
            "grouped": "use age::{Encryptor, x25519::Recipient};",
            "other crate": "use ecb::Decryptor;\nfn f() { cbc::Decryptor::new(k); my_age::x25519(); }",
            "a field named age": "fn f(p: &P) -> u8 { p.age }",
            "comment": "// age::x25519::Identity::generate()\nfn f() {}",
            "string": 'const S: &str = "age::scrypt and with_user_passphrase";',
        }
        for name, source in allowed.items():
            with self.subTest(name):
                self.assertEqual(reasons(source), [], f"{name} was reported")

    def test_skips_test_only_code(self):
        source = """
            fn real(s: &str) { age::x25519::Recipient::from_str(s); }
            #[cfg(test)]
            pub(crate) mod test_keys {
                pub fn identity() -> age::x25519::Identity { age::x25519::Identity::generate() }
                fn d() { age::Decryptor::new(f); }
            }
        """
        self.assertEqual(reasons(source), [])

    def test_reports_the_line(self):
        found, _ = rule.check_source("fn a() {}\n\nuse age::scrypt;\n", "x.rs")
        self.assertEqual([f.line for f in found], [3])


class ManifestRule(unittest.TestCase):
    def check(self, text: str) -> list[str]:
        return [f.reason for f in rule.check_manifest(text, "Cargo.toml")]

    def test_reports_features_and_loose_versions(self):
        cases = {
            "crate features": '[dependencies]\nage = { workspace = true, features = ["ssh"] }\n',
            "another feature next to legacy": (
                '[workspace.dependencies]\n'
                'age = { version = "=0.13.0", default-features = false, features = ["legacy", "armor"] }\n'
            ),
            "workspace features": (
                '[workspace.dependencies]\n'
                'age = { version = "=0.13.0", default-features = false, features = ["plugin"] }\n'
            ),
            "default features": '[workspace.dependencies]\nage = { version = "=0.13.0" }\n',
            "range": '[workspace.dependencies]\nage = { version = "0.13", default-features = false }\n',
            "bare version": '[dependencies]\nage = "=0.13.0"\n',
            "renamed": (
                '[dependencies]\n'
                'enc = { package = "age", version = "0.13", default-features = false }\n'
            ),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertTrue(self.check(text), f"{name} was not reported")

    def test_allows_the_pinned_dependency(self):
        text = (
            '[workspace.dependencies]\n'
            'age = { version = "=0.13.0", default-features = false, features = ["legacy"] }\n'
            '[dependencies]\n'
            'age.workspace = true\n'
            '[dev-dependencies]\n'
            'age = { version = "0.13", features = ["armor"] }\n'
        )
        self.assertEqual(self.check(text), [])


class RepositoryWalk(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        self.write("warpgate-x/Cargo.toml", '[package]\nname = "warpgate-x"\n')
        self.write("warpgate-x/src/lib.rs", "#[cfg(test)]\nmod tests;\nmod inner;\n")
        self.write("warpgate-x/src/inner.rs", "pub fn f() {}\n")
        self.write("warpgate-x/src/tests.rs", "fn t() { age::x25519::Identity::generate(); }\n")
        self.write("warpgate-x/tests/e2e.rs", "fn t() { age::Decryptor::new(f); }\n")
        self.write("vendor/age/src/lib.rs", "pub fn f() { age::scrypt::Recipient::new(p); }\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path: str, text: str) -> None:
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def test_test_code_and_vendor_are_skipped(self):
        findings, checked = rule.check_repository(self.root)
        self.assertEqual(findings, [])
        self.assertEqual(checked, 2)

    def test_gateway_code_is_checked(self):
        self.write("warpgate-x/src/inner.rs", "pub fn f() { age::x25519::Identity::generate(); }\n")
        findings, _ = rule.check_repository(self.root)
        self.assertEqual([f.path for f in findings], ["warpgate-x/src/inner.rs"])


if __name__ == "__main__":
    unittest.main()
