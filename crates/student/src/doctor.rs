//! What is installed on this computer: the outside tools and the Python modules the scripts use.

use crate::catalogue::Catalogue;
use crate::ui;
use std::collections::BTreeMap;
use std::process::Command;

/// Module name, what needs it, and the pip extra that brings it.
const MODULES: &[(&str, &str, &str)] = &[
    ("PIL", "picture gates and drawings", "ctfa-student"),
    ("Crypto", "AES and number helpers", "ctfa-student[crypto]"),
    (
        "sympy",
        "factoring and discrete logarithms",
        "ctfa-student[crypto]",
    ),
    ("z3", "inverting password checks", "ctfa-student[rev]"),
    (
        "angr",
        "symbolic execution of programs",
        "ctfa-student[rev]",
    ),
];

fn installed(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

fn has_module(python: &str, module: &str) -> bool {
    Command::new(python)
        .args(["-I", "-c", &format!("import {module}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

pub fn report(catalogue: &Catalogue) -> String {
    let mut groups: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for category in catalogue.categories() {
        for tool in catalogue.in_category(&category) {
            let entry = groups.entry(category.clone()).or_default();
            if !entry.iter().any(|(b, _)| *b == tool.binary) {
                entry.push((tool.binary.clone(), installed(&tool.binary)));
            }
        }
    }
    let mut out = ui::title("Outside tools") + "\n";
    for (category, tools) in &groups {
        let missing: Vec<&str> = tools
            .iter()
            .filter(|(_, ok)| !ok)
            .map(|(b, _)| b.as_str())
            .collect();
        out += &format!(
            "  {category}: {} of {} found",
            tools.len() - missing.len(),
            tools.len()
        );
        if !missing.is_empty() {
            out += &format!("; {} {}", ui::warn("missing:"), missing.join(", "));
        }
        out += "\n";
    }
    let python = crate::scripts::python();
    out += &format!("{}\n", ui::title(&format!("Python modules ({python})")));
    for (module, what, extra) in MODULES {
        if has_module(&python, module) {
            out += &format!("  {module}: found ({what})\n");
        } else {
            out += &format!(
                "  {module}: {} ({what}); pip install \"{extra}\"\n",
                ui::warn("missing")
            );
        }
    }
    out + "Missing outside tools are skipped, not fatal. pip cannot install them; use your package manager.\n"
}
