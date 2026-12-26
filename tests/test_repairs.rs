use si_security_audit_room::*;

fn diff(line: &str) -> String {
    format!("diff --git a/app.py b/app.py\n+++ b/app.py\n@@ -0,0 +1 @@\n+{line}\n")
}

fn flags(id: &str, text: &str) -> bool {
    !run_check(id, text).unwrap().passed
}

#[test]
fn sql_built_from_parts_is_flagged() {
    for line in [
        r#"cursor.execute("SELECT * FROM u WHERE id=" + uid)"#,
        r#"cursor.execute("SELECT * FROM u WHERE id=%s" % uid)"#,
        r#"db.execute("delete from t where id={}".format(uid))"#,
        r#"q = "SELECT name FROM u WHERE n='" + name"#,
    ] {
        assert!(flags("sql_injection", &diff(line)), "{line}");
    }
    let safe = r#"cursor.execute("SELECT * FROM u WHERE id=%s", (uid,))"#;
    assert!(!flags("sql_injection", &diff(safe)));
}

#[test]
fn only_the_exact_local_host_may_use_http() {
    for url in [
        "http://localhost.evil.com/x",
        "http://127.0.0.1.evil.com",
        "http://localhost@evil.com",
        "http://example.community",
    ] {
        assert!(
            flags("http_not_https", &diff(&format!("u = \"{url}\""))),
            "{url}"
        );
    }
    for url in [
        "http://localhost:8080/x",
        "http://127.0.0.1",
        "http://[::1]:3000/",
    ] {
        assert!(
            !flags("http_not_https", &diff(&format!("u = \"{url}\""))),
            "{url}"
        );
    }
}

#[test]
fn text_that_is_not_a_diff_is_still_checked() {
    assert!(flags("critical_eval", "eval(user_input)\n"));
}

#[test]
fn added_lines_that_start_with_plus_signs_are_checked() {
    assert!(flags("critical_eval", &diff("++ eval(user_input)")));
}

#[test]
fn a_plain_unified_diff_names_its_files() {
    let text = "--- a/.env\n+++ b/.env\n@@ -0,0 +1 @@\n+A=1\n";
    assert!(flags("sensitive_file_exposure", text));
}

#[test]
fn sensitive_file_names_are_whole_words() {
    let touch = |f: &str| format!("diff --git a/{f} b/{f}\n");
    for f in [
        "src/tokenizer.rs",
        "src/token.rs",
        "docs/password-policy.md",
        "src/shadow_map.c",
    ] {
        assert!(!flags("sensitive_file_exposure", &touch(f)), "{f}");
    }
    for f in [
        ".env",
        "deploy/.env.prod",
        "secrets/db.yml",
        "api_token.txt",
        "client_secret.json",
        "server.key",
        "home/.ssh/id_rsa",
    ] {
        assert!(flags("sensitive_file_exposure", &touch(f)), "{f}");
    }
}

#[test]
fn a_variable_given_to_a_shell_or_to_inner_html_is_flagged() {
    assert!(flags("command_injection", &diff("os.system(cmd)")));
    assert!(flags("xss", &diff("el.innerHTML = userBio")));
}

#[test]
fn a_file_name_cannot_add_markdown_to_the_report() {
    let text = "diff --git a/y b/x`![p](u).env\n";
    let report = generate_report(&run_all_checks(text), None, None, None);
    assert!(!report.contains("x`!["), "{report}");
}

#[test]
fn commands_that_do_nothing_are_errors() {
    let mut room = SecurityAuditRoom::empty();
    for line in [
        "actuator nothing",
        "actuator block_merge soon",
        "alarm set a sql_injection_count,>>,0 5",
        "alarm set a sql_injection_count,>,NaN 5",
        "alarm set a sql_injection_count 5",
        "alarm set a x,>,0 often",
    ] {
        assert!(room.handle_command(line).contains("error"), "{line}");
    }
}

#[test]
fn a_block_is_not_overwritten_by_a_comment() {
    let text = diff("el.innerHTML = x + eval(user_input)");
    for _ in 0..40 {
        let mut room = SecurityAuditRoom::new(text.clone(), "127.0.0.1", 0);
        room.handle_command("tick");
        assert_eq!(
            room.base.actuator_ctx.metadata["last_event"],
            "block_merge:REQUEST_CHANGES"
        );
    }
}

#[test]
fn a_removed_dashes_line_does_not_hide_the_added_plus_line() {
    // Inside a hunk, "--- x" then "+++ y" are a removed and an added line.
    let diff = "diff --git a/q.js b/q.js\n--- a/q.js\n+++ b/q.js\n@@ -1 +1 @@\n--- old comment\n+++ eval(userInput)\n";
    assert!(!si_security_audit_room::scanner::check_critical_eval(diff).passed);
}

#[test]
fn an_at_sign_variable_is_not_a_hunk_marker() {
    let code = "@@count = 0\neval(user_input)";
    assert!(!si_security_audit_room::scanner::check_critical_eval(code).passed);
}
