"""Tests of the rule in no_ticket_insert.py: each way of writing a new ticket
is reported; reading, spending and deleting tickets, and test code, are not.

Usage: python3 -m unittest discover -s security -p 'test_no_ticket_insert.py'
"""

import tempfile
import unittest
from pathlib import Path

import no_ticket_insert as rule


def reasons(source: str) -> list[str]:
    found, _ = rule.check_source(source, "x.rs")
    return [f.reason for f in found]


class SourceRule(unittest.TestCase):
    def test_reports_each_way_of_writing_a_ticket(self):
        violations = {
            "active model": "fn f() { let t = Ticket::ActiveModel { id: Set(id), ..Default::default() }; }",
            "qualified active model": "fn f() { e::Ticket::ActiveModel { id: Set(id) }.insert(db); }",
            "full path": "fn f() { warpgate_db_entities::Ticket::ActiveModel::default(); }",
            "grouped import": "use warpgate_db_entities::Ticket::{ActiveModel, Column};",
            "entity insert": "fn f() { Ticket::Entity::insert(model).exec(db); }",
            "entity insert_many": "fn f() { Ticket::Entity::insert_many(rows).exec(db); }",
            "glob import": "use warpgate_db_entities::Ticket::*;",
            "renamed import": "use warpgate_db_entities::Ticket as T;",
            "sea-query entity": "fn f() { Query::insert().into_table(Ticket::Entity); }",
            "sea-query alias": 'fn f() { Query::insert().into_table(Alias::new("tickets")); }',
            "sea-query name": 'fn f() { Query::insert().into_table("tickets"); }',
            "raw sql": 'const Q: &str = "INSERT INTO tickets (id) VALUES ($1)";',
            "raw sql quoted": 'const Q: &str = "insert into \\"tickets\\" (id) values (?)";',
            "raw sql multiline": 'const Q: &str = r#"\n    INSERT\n    INTO tickets (id)\n"#;',
        }
        for name, source in violations.items():
            with self.subTest(name):
                self.assertTrue(reasons(source), f"{name} was not reported")

    def test_allows_reading_spending_and_deleting(self):
        allowed = {
            "find": "fn f() { Ticket::Entity::find().filter(Ticket::Column::UserId.eq(u)).all(db); }",
            "delete": "fn f() { Ticket::Entity::delete_by_id(id).exec(db); }",
            "spend": "fn f() { Ticket::Entity::update_many().col_expr(Ticket::Column::UsesLeft, e); }",
            "model": "fn f(t: Ticket::Model) -> Uuid { t.id }",
            "origin": "fn f() -> bool { o == Ticket::TicketOrigin::RoleAccess }",
            "other table": 'const Q: &str = "INSERT INTO ticket_requests (id) VALUES (1)";',
            "migration copy": 'const Q: &str = "INSERT INTO tickets_new SELECT * FROM x";',
            "comment": "// Ticket::ActiveModel { .. }.insert(db)\n/* INSERT INTO tickets */ fn f() {}",
            "doc comment": "/// No code builds a `Ticket::ActiveModel`\nfn f() {}",
        }
        for name, source in allowed.items():
            with self.subTest(name):
                self.assertEqual(reasons(source), [], f"{name} was reported")

    def test_skips_test_only_code(self):
        source = """
            fn real() {}
            #[cfg(test)]
            mod tests {
                fn seed() { Ticket::ActiveModel { id: Set(id) }.insert(db); }
                const Q: &str = "INSERT INTO tickets (id) VALUES (1)";
            }
            #[cfg(all(test, feature = "sqlite"))]
            fn helper() { Ticket::Entity::insert(m); }
        """
        self.assertEqual(reasons(source), [])

    def test_code_after_a_test_module_is_checked(self):
        source = """
            #[cfg(test)]
            mod tests { const Q: &str = "x"; }
            const R: &str = "INSERT INTO tickets (id) VALUES (1)";
        """
        self.assertTrue(reasons(source))

    def test_reports_the_line(self):
        found, _ = rule.check_source("fn a() {}\n\nfn f() { Ticket::ActiveModel::default(); }\n", "x.rs")
        self.assertEqual([f.line for f in found], [3])


class RepositoryWalk(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.write("warpgate-x/Cargo.toml", '[package]\nname = "warpgate-x"\n')
        self.write("warpgate-x/src/lib.rs", "#[cfg(test)]\nmod tests;\nmod inner;\n")
        self.write("warpgate-x/src/inner.rs", "pub fn f() {}\n")
        self.write("warpgate-x/src/tests.rs", "fn t() { Ticket::ActiveModel::default(); }\n")
        self.write("warpgate-x/tests/e2e.rs", "fn t() { Ticket::ActiveModel::default(); }\n")
        self.write("vendor/y/src/lib.rs", "fn t() { Ticket::ActiveModel::default(); }\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path: str, text: str):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def test_clean_repository(self):
        findings, checked = rule.check_repository(self.root)
        self.assertEqual(findings, [])
        self.assertEqual(checked, 2)

    def test_reports_program_code(self):
        self.write("warpgate-x/src/inner.rs", "pub fn f() { Ticket::Entity::insert(m); }\n")
        findings, _ = rule.check_repository(self.root)
        self.assertEqual([f.path for f in findings], ["warpgate-x/src/inner.rs"])

    def test_tools_are_checked_too(self):
        self.write("warpgate-agent/Cargo.toml", '[package]\nname = "warpgate-agent"\n')
        self.write("warpgate-agent/src/main.rs", "fn main() { Ticket::ActiveModel::default(); }\n")
        findings, _ = rule.check_repository(self.root)
        self.assertEqual([f.path for f in findings], ["warpgate-agent/src/main.rs"])


if __name__ == "__main__":
    unittest.main()
