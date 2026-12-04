"""Tests of the rule in no_process_launch.py: each way of starting a process
is reported, harmless uses and excluded code are not.

Usage: python3 -m unittest discover -s security -p 'test_no_process_launch.py'
"""

import tempfile
import unittest
from pathlib import Path

import no_process_launch as rule


def reasons(source: str) -> list[str]:
    found, _ = rule.check_source(source, "x.rs")
    return [f.reason for f in found]


class SourceRule(unittest.TestCase):
    def test_reports_each_way_of_starting_a_process(self):
        violations = {
            "std::process::Command::new": 'fn f() { std::process::Command::new("sh"); }',
            "imported Command": "use std::process::Command;\nfn f() { Command::new(\"sh\"); }",
            "imported Child": "use std::process::{Child, Stdio};",
            "renamed module": "use std::process as p;\nfn f() { p::Command::new(\"sh\"); }",
            "grouped module": "use std::{io, process};",
            "grouped self": "use std::process::{self};",
            "tokio": "async fn f() { tokio::process::Command::new(\"sh\").spawn(); }",
            "tokio module": "use tokio::process;",
            "CommandExt": "use std::os::unix::process::CommandExt;",
            "pre_exec": "fn f(c: &mut C) { unsafe { c.pre_exec(|| Ok(())) }; }",
            "libc exec": "fn f() { unsafe { libc::execve(p, a, e) }; }",
            "libc fork": "fn f() { unsafe { libc::fork() }; }",
            "libc system": "fn f() { unsafe { libc::system(c) }; }",
            "libc posix_spawn": "fn f() { unsafe { libc::posix_spawnp(a, b, c, d, e, f) }; }",
            "nix fork": "fn f() { nix::unistd::fork(); }",
            "nix execv": "use nix::unistd::execv;",
            "extern fork": 'extern "C" { fn fork() -> i32; }',
            "unsafe extern exec": 'unsafe extern "C" { fn execvp(f: *const u8, a: *const *const u8) -> i32; }',
            "windows": "fn f() { CreateProcessW(); }",
        }
        for name, source in violations.items():
            with self.subTest(name):
                self.assertTrue(reasons(source), f"{name} was not reported")

    def test_allows_harmless_items_and_unrelated_code(self):
        allowed = {
            "exit": "fn f() { std::process::exit(1); }",
            "imported exit": "use std::process::exit;",
            "id": 'fn f() { format!("{}", std::process::id()); }',
            "ExitCode": "use std::process::ExitCode;",
            "comment": "// std::process::Command::new(\"sh\")\n/* libc::fork() */ fn f() {}",
            "string": 'const S: &str = "std::process::Command and fork() and CommandExt";',
            "raw string": 'const S: &str = r#"tokio::process::Command"#;',
            "clone impl": "impl Clone for X { fn clone(&self) -> Self { X } }",
            "local fork fn": "fn fork(&self) -> Self { self.clone() }",
            "lifetime": "fn f<'a>(x: &'a str) -> &'a str { x }",
            "char literal": "fn f() -> char { '\"' }",
        }
        for name, source in allowed.items():
            with self.subTest(name):
                self.assertEqual(reasons(source), [], f"{name} was reported")

    def test_skips_test_only_code(self):
        source = """
            fn real() {}
            #[cfg(test)]
            mod tests {
                use std::process::Command;
                fn git() { Command::new("git"); }
            }
            #[cfg(all(test, feature = "sqlite"))]
            fn helper() { std::process::Command::new("sh"); }
            #[cfg(test)]
            use tokio::process::Command;
        """
        self.assertEqual(reasons(source), [])

    def test_checks_code_that_is_not_test_only(self):
        for cfg in ["not(test)", "any(test, unix)", "unix", 'feature = "test"']:
            with self.subTest(cfg):
                source = f'#[cfg({cfg})]\nfn f() {{ std::process::Command::new("sh"); }}'
                self.assertTrue(reasons(source))

    def test_reports_the_line(self):
        found, _ = rule.check_source('fn a() {}\n\nfn f() { libc::fork(); }\n', "x.rs")
        self.assertEqual([f.line for f in found], [3])

    def test_lists_test_only_module_declarations(self):
        _, modules = rule.check_source(
            "#[cfg(test)]\nmod tests;\n#[cfg(all(test, unix))]\npub(crate) mod more;\nmod real;",
            "x.rs",
        )
        self.assertEqual(modules, ["tests", "more"])


class ManifestRule(unittest.TestCase):
    def check(self, text: str) -> list[str]:
        return [f.reason for f in rule.check_manifest(text, "Cargo.toml")]

    def test_reports_process_crates_and_features(self):
        cases = {
            "crate": '[dependencies]\nduct = "0.13"\n',
            "renamed crate": '[dependencies]\nrun = { package = "subprocess", version = "0.2" }\n',
            "target crate": "[target.'cfg(unix)'.dependencies]\nasync-process = \"2\"\n",
            "tokio process": '[dependencies]\ntokio = { version = "1", features = ["process"] }\n',
            "tokio full": '[workspace.dependencies]\ntokio = { version = "1", features = ["full"] }\n',
            "nix process": '[dependencies.nix]\nversion = "0.31"\nfeatures = ["user", "process"]\n',
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertTrue(self.check(text), f"{name} was not reported")

    def test_allows_other_dependencies(self):
        text = """
            [dependencies]
            tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
            nix = { version = "0.31", features = ["user"] }
            vt100 = "0.16"
            [dev-dependencies]
            duct = "0.13"
            [build-dependencies]
            subprocess = "0.2"
        """
        self.assertEqual(self.check(text.replace("            ", "")), [])


class RepositoryWalk(unittest.TestCase):
    """A small repository with one gateway crate and the excluded places"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        self.write("warpgate-x/Cargo.toml", '[package]\nname = "warpgate-x"\n')
        self.write("warpgate-x/src/lib.rs", "#[cfg(test)]\nmod tests;\nmod inner;\n")
        self.write("warpgate-x/src/inner.rs", "pub fn f() {}\n")
        self.write("warpgate-x/src/tests.rs", 'fn t() { std::process::Command::new("sh"); }\n')
        self.write("warpgate-x/build.rs", 'fn main() { std::process::Command::new("cc"); }\n')
        self.write("warpgate-x/tests/e2e.rs", 'fn t() { std::process::Command::new("ssh"); }\n')
        for crate in rule.EXCLUDED_CRATES:
            self.write(f"{crate}/Cargo.toml", f'[package]\nname = "{crate}"\n')
            self.write(f"{crate}/src/main.rs", 'fn main() { std::process::Command::new("ssh"); }\n')
        for path in rule.EXCLUDED_FILES:
            self.write(path, 'fn main() { std::process::Command::new("sudo"); }\n')
        self.write("vendor/third/Cargo.toml", '[package]\nname = "third"\n')
        self.write("vendor/third/src/lib.rs", "fn f() { libc::fork(); }\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path: str, text: str):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or not path.endswith("Cargo.toml"):
            target.write_text(text)

    def test_excluded_places_pass(self):
        findings, checked = rule.check_repository(self.root)
        self.assertEqual(findings, [])
        self.assertGreater(checked, 0)
        self.assertEqual(rule.main(["", str(self.root)]), 0)

    def test_a_launch_in_gateway_code_fails(self):
        self.write("warpgate-x/src/inner.rs", 'pub fn f() { std::process::Command::new("sh"); }\n')
        findings, _ = rule.check_repository(self.root)
        self.assertEqual([(f.path, f.line) for f in findings], [("warpgate-x/src/inner.rs", 1)])
        self.assertEqual(rule.main(["", str(self.root)]), 1)

    def test_a_process_dependency_in_a_gateway_crate_fails(self):
        manifest = self.root / "warpgate-x/Cargo.toml"
        manifest.write_text(manifest.read_text() + '[dependencies]\nduct = "0.13"\n')
        self.assertEqual(rule.main(["", str(self.root)]), 1)

    def test_a_new_crate_is_checked(self):
        self.write("warpgate-new/Cargo.toml", '[package]\nname = "warpgate-new"\n')
        self.write("warpgate-new/src/lib.rs", "use tokio::process::Command;\n")
        self.assertEqual(rule.main(["", str(self.root)]), 1)

    def test_the_library_next_to_the_dispatcher_is_checked(self):
        self.write("warpgate-named-ops/Cargo.toml", '[package]\nname = "warpgate-named-ops"\n')
        self.write("warpgate-named-ops/src/lib.rs", "use std::process::Command;\n")
        self.assertEqual(rule.main(["", str(self.root)]), 1)


if __name__ == "__main__":
    unittest.main()
