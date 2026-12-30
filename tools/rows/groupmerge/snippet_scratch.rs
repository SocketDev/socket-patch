
    // ---- scratch (not for main): print the two snippets ----
    #[test]
    fn scratch_print_snippets() {
        let mut result = RewriteResult::default();
        warn(&files(&["build.mill", "project.scala"]), &[dep(true), dep(false)], &mut result);
        for w in &result.warnings {
            eprintln!("SNIPPET {}\n{}\nEND", w.code, w.detail);
        }
    }
}
