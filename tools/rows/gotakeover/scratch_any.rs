/// Like `scratch_run`, but the stand-in is started for any command and the
/// args are passed as given (a vendored `scan` or `get` beside a patch API).
#[test]
#[ignore]
fn scratch_any() {
    let proj = PathBuf::from(std::env::var("SCRATCH_PROJ").unwrap());
    let args_s = std::env::var("SCRATCH_ARGS").unwrap();
    let args: Vec<&str> = args_s.split('|').collect();
    let env_s = std::env::var("SCRATCH_ENV").unwrap_or_default();
    let envs: Vec<(&str, &str)> = env_s
        .split('|')
        .filter(|s| !s.is_empty())
        .map(|kv| kv.split_once('=').unwrap())
        .collect();
    let mut cmd = hermetic_command(&binary());
    hermetic::scrub_crawler_inputs(&mut cmd);
    cmd.current_dir(&proj);
    for (k, v) in &envs {
        cmd.env(k, v);
    }
    let fixture = prebuilt_common::Server::project_with_env(&proj, &envs);
    cmd.args(&args);
    fixture.command(&mut cmd);
    let out = cmd.output().expect("run socket-patch");
    println!(
        "SCRATCH exit={}\n--stdout--\n{}\n--stderr--\n{}",
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
