/// Like `scratch_any`, but the stand-in serves another root
/// (`SCRATCH_SRV_PROJ`) with an env of its own (`SCRATCH_SRV_ENV`): a
/// machine that holds the upstream package serves one that does not.
#[test]
#[ignore]
fn scratch_two() {
    let proj = PathBuf::from(std::env::var("SCRATCH_PROJ").unwrap());
    let srv = PathBuf::from(std::env::var("SCRATCH_SRV_PROJ").unwrap());
    let args_s = std::env::var("SCRATCH_ARGS").unwrap();
    let args: Vec<&str> = args_s.split('|').collect();
    let env_s = std::env::var("SCRATCH_ENV").unwrap_or_default();
    let envs: Vec<(&str, &str)> = env_s
        .split('|')
        .filter(|s| !s.is_empty())
        .map(|kv| kv.split_once('=').unwrap())
        .collect();
    let senv_s = std::env::var("SCRATCH_SRV_ENV").unwrap_or_default();
    let senvs: Vec<(&str, &str)> = senv_s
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
    let fixture = prebuilt_common::Server::project_with_env(&srv, &senvs);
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
