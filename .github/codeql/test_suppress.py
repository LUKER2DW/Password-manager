"""Tests of suppress.py: which alerts it leaves out of CodeQL's results, and which it keeps.

Run: python3 -m unittest discover -s .github/codeql -p "test_*.py"
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import suppress  # noqa: E402

RULE = "rust/cleartext-logging"


def lines(text: str) -> list[str]:
    return text.strip("\n").split("\n")


def line_of(text: list[str], marker: str) -> int:
    """The 1-based number of the line holding `marker`."""
    return next(n for n, line in enumerate(text, 1) if marker in line)


class Reviewed(unittest.TestCase):
    def check(self, source: str, expected: bool, rule: str = RULE, marker: str = "ALERT"):
        text = lines(source)
        ok, _ = suppress.reviewed(text, line_of(text, marker), rule)
        self.assertEqual(ok, expected, source)

    def test_a_comment_right_above(self):
        self.check(
            """
    // codeql[rust/cleartext-logging] The command's purpose: the password asked for.
    println!("{}", password); // ALERT
""",
            True,
        )

    def test_another_rule_or_no_reason(self):
        source = """
    // codeql[rust/hard-coded-cryptographic-value] A label, not a key at all.
    println!("{}", password); // ALERT
"""
        self.check(source, False)
        self.check(
            """
    // codeql[rust/cleartext-logging] Fine.
    println!("{}", password); // ALERT
""",
            False,
        )

    def test_several_rules(self):
        self.check(
            """
    // codeql[rust/hard-coded-cryptographic-value, rust/cleartext-logging] Both are fine here.
    println!("{}", password); // ALERT
""",
            True,
        )

    def test_a_comment_over_several_lines(self):
        self.check(
            """
        // codeql[rust/cleartext-logging] The command's purpose: `vault list` shows each item's
        // title, username and website to the person who asked; no password is printed.
        println!(
            "{}  {}",
            truncate(&r.title, 28), // ALERT
            r.url
        );
""",
            True,
        )

    def test_an_argument_of_a_call_whose_first_line_has_the_comment(self):
        self.check(
            """
        // codeql[rust/cleartext-logging] Only the generated password's length is said here.
        say!(
            ctx,
            "A {length}-character password", // ALERT
""",
            True,
        )

    def test_a_statement_between_stops_the_search(self):
        self.check(
            """
    // codeql[rust/cleartext-logging] The command's purpose: the password asked for.
    println!("{}", title);
    println!("{}", password); // ALERT
""",
            False,
        )

    def test_a_blank_line_stops_the_search(self):
        self.check(
            """
    // codeql[rust/cleartext-logging] The command's purpose: the password asked for.

    println!("{}", password); // ALERT
""",
            False,
        )

    def test_a_dereference_is_code_not_a_comment(self):
        # `*count += 1;` starts with `*` but ends a statement: the comment above it is not
        # this alert's.
        self.check(
            """
    // codeql[rust/cleartext-logging] The command's purpose: the password asked for.
    println!("{}", title);
    *count += 1;
    println!("{}", password); // ALERT
""",
            False,
        )
        self.check(
            """
    // codeql[rust/cleartext-logging] The command's purpose: the password asked for.
    * count
    println!("{}", password); // ALERT
""",
            True,
        )

    def test_a_java_annotation_or_a_rust_attribute_between(self):
        self.check(
            """
                    // codeql[java/android/insecure-local-authentication] A presence check
                    // before filling from a vault that is already open in this process.
                    @Override
                    public void onAuthenticationSucceeded(Result result) { // ALERT
""",
            True,
            rule="java/android/insecure-local-authentication",
        )
        self.check(
            """
    // codeql[rust/cleartext-logging] The command's purpose: the password asked for.
    #[allow(clippy::print_stdout)]
    println!("{}", password); // ALERT
""",
            True,
        )

    def test_a_block_comment(self):
        self.check(
            """
    /* codeql[js/redos] The pattern runs on the extension's own strings only. */
    const pattern = /(a+)+$/; // ALERT
""",
            True,
            rule="js/redos",
        )

    def test_nothing_above(self):
        self.check('println!("{}", password); // ALERT', False)


class TestModules(unittest.TestCase):
    def test_a_top_level_test_module(self):
        text = lines(
            """
fn real() {}

#[cfg(test)]
mod tests {
    fn helper() {
        let key = [0u8; 32];
    }
}

fn after() {}
"""
        )
        spans = suppress.test_modules(text)
        self.assertEqual(spans, [(line_of(text, "#[cfg(test)]"), line_of(text, "fn after") - 2)])

    def test_cfg_all_test_and_attributes_between(self):
        text = lines(
            """
#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    fn helper() {}
}
"""
        )
        self.assertEqual(suppress.test_modules(text), [(1, 5)])

    def test_not_a_module(self):
        self.assertEqual(suppress.test_modules(lines("#[cfg(test)]\nfn helper() {}\n")), [])


class EndToEnd(unittest.TestCase):
    def test_results_left_out_and_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "src").mkdir()
            (root / "src" / "main.rs").write_text(
                "\n".join(
                    [
                        "fn main() {",
                        "    // codeql[rust/cleartext-logging] The command's purpose: shown on request.",
                        '    println!("{}", secret);',
                        '    println!("{}", other);',
                        "}",
                        "",
                        "#[cfg(test)]",
                        "mod tests {",
                        "    const KEY: [u8; 4] = [1, 2, 3, 4];",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            results = root / "results"
            results.mkdir()

            def result(rule: str, line: int, uri: str = "src/main.rs") -> dict:
                return {
                    "ruleId": rule,
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": line},
                            }
                        }
                    ],
                }

            sarif = results / "rust.sarif"
            sarif.write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "results": [
                                    result(RULE, 3),
                                    result(RULE, 4),
                                    result("rust/hard-coded-cryptographic-value", 9),
                                    result(RULE, 1, "../outside.rs"),
                                    result(RULE, 1, "src/missing.rs"),
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            argv = sys.argv
            sys.argv = ["suppress.py", str(results), str(root)]
            try:
                self.assertEqual(suppress.main(), 0)
            finally:
                sys.argv = argv
            kept = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
            places = [
                (r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                 r["locations"][0]["physicalLocation"]["region"]["startLine"])
                for r in kept
            ]
            # The reviewed one and the test module's are out; the unreviewed one and those in
            # files it can't read stay.
            self.assertEqual(
                places, [("src/main.rs", 4), ("../outside.rs", 1), ("src/missing.rs", 1)]
            )


if __name__ == "__main__":
    unittest.main()
