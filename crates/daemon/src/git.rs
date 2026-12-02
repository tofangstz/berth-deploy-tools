use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{bail, Context, Result};
use berth_core::rpc::CommitInfo;
use tokio::process::Command;

/// Ensure an ed25519 deploy keypair exists for `project_name`, returning `(private_key_path, public_key_text)`.
pub async fn ensure_deploy_key(ssh_dir: &Path, project_name: &str) -> Result<(PathBuf, String)> {
    std::fs::create_dir_all(ssh_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(ssh_dir, std::fs::Permissions::from_mode(0o700));
    }

    let priv_path = ssh_dir.join(format!("{}_ed25519", project_name));
    let pub_path = ssh_dir.join(format!("{}_ed25519.pub", project_name));

    if !priv_path.is_file() || !pub_path.is_file() {
        let out = Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                &format!("berth-deploy-{}", project_name),
                "-f",
            ])
            .arg(&priv_path)
            .output()
            .await
            .context("failed to execute ssh-keygen")?;
        if !out.status.success() {
            bail!(
                "ssh-keygen failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600));
    }

    let pub_key = std::fs::read_to_string(&pub_path)
        .context("failed to read generated deploy public key")?
        .trim()
        .to_string();
    Ok((priv_path, pub_key))
}

fn git_cmd(ssh_key: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let Some(key) = ssh_key {
        cmd.env(
            "GIT_SSH_COMMAND",
            format!(
                "ssh -i '{}' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new",
                key.display()
            ),
        );
    }
    cmd
}

pub async fn clone_repo(
    git_url: &str,
    branch: Option<&str>,
    dest: &Path,
    ssh_key: Option<&Path>,
) -> Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut cmd = git_cmd(ssh_key);
    cmd.arg("clone");
    if let Some(b) = branch {
        if !b.trim().is_empty() {
            cmd.args(["--branch", b, "--single-branch"]);
        }
    }
    cmd.arg(git_url).arg(dest);
    let out = cmd.output().await.context("failed to invoke git clone")?;
    if !out.status.success() {
        bail!(
            "git clone failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub async fn current_sha(repo_path: &Path) -> Result<String> {
    let out = git_cmd(None)
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_path)
        .output()
        .await?;
    if !out.status.success() {
        bail!("git rev-parse HEAD failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub async fn current_short_sha(repo_path: &Path) -> Result<String> {
    let out = git_cmd(None)
        .args(["rev-parse", "--short=7", "HEAD"])
        .current_dir(repo_path)
        .output()
        .await?;
    if !out.status.success() {
        bail!("git rev-parse --short HEAD failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub async fn is_dirty(repo_path: &Path) -> Result<bool> {
    let out = git_cmd(None)
        .args(["status", "--porcelain"])
        .current_dir(repo_path)
        .output()
        .await?;
    if !out.status.success() {
        return Ok(false);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Ignore untracked .env / .env.applied
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.ends_with(".env") || trimmed.ends_with(".env.applied") {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

pub async fn fetch_branch(repo_path: &Path, branch: &str, ssh_key: Option<&Path>) -> Result<()> {
    let fetch = git_cmd(ssh_key)
        .args(["fetch", "origin", branch])
        .current_dir(repo_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await?;
    if !fetch.status.success() {
        bail!(
            "git fetch failed: {}",
            String::from_utf8_lossy(&fetch.stderr).trim()
        );
    }
    Ok(())
}

/// Resolve a revision (SHA, tag, branch, `origin/main`) to `(full_sha, short_sha)`.
pub async fn resolve_rev(repo_path: &Path, rev: &str) -> Result<(String, String)> {
    let commit_spec = format!("{}^{{commit}}", rev);
    let full = git_cmd(None)
        .args(["rev-parse", "--verify", &commit_spec])
        .current_dir(repo_path)
        .output()
        .await?;
    if !full.status.success() {
        bail!(
            "unknown git revision '{}': {}",
            rev,
            String::from_utf8_lossy(&full.stderr).trim()
        );
    }
    let full_sha = String::from_utf8_lossy(&full.stdout).trim().to_string();
    let short = git_cmd(None)
        .args(["rev-parse", "--short=7", &full_sha])
        .current_dir(repo_path)
        .output()
        .await?;
    let short_sha = if short.status.success() {
        String::from_utf8_lossy(&short.stdout).trim().to_string()
    } else {
        full_sha.chars().take(7).collect()
    };
    Ok((full_sha, short_sha))
}

/// Returns true if `ancestor` is an ancestor of (or equal to) `descendant`.
pub async fn is_ancestor(repo_path: &Path, ancestor: &str, descendant: &str) -> Result<bool> {
    let out = git_cmd(None)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .current_dir(repo_path)
        .output()
        .await?;
    Ok(out.status.success())
}

/// Count commits between `base` (or `HEAD`) and local `origin/<branch>` without network I/O.
pub async fn local_behind_count(repo_path: &Path, base_sha: Option<&str>, branch: &str) -> usize {
    let base = base_sha.unwrap_or("HEAD");
    let range = format!("{}..origin/{}", base, branch);
    let Ok(out) = git_cmd(None)
        .args(["rev-list", "--count", &range])
        .current_dir(repo_path)
        .output()
        .await
    else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<usize>()
        .unwrap_or(0)
}

/// List commits from `from_sha` (exclusive) to `to_sha` (inclusive) in chronological order.
/// When `from_sha` is `None` (never deployed yet), returns up to 10 recent commits ending at `to_sha`.
pub async fn commits_in_range(
    repo_path: &Path,
    from_sha: Option<&str>,
    to_sha: &str,
) -> Result<Vec<CommitInfo>> {
    let mut cmd = git_cmd(None);
    cmd.args(["log", "--reverse", "--format=%H%x1f%h%x1f%s%x1f%an%x1f%aI"]);
    if let Some(from) = from_sha {
        cmd.arg(format!("{}..{}", from, to_sha));
    } else {
        cmd.args(["-n", "10", to_sha]);
    }
    let out = cmd.current_dir(repo_path).output().await?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let mut commits = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let parts: Vec<&str> = line.split('\x1f').collect();
        if parts.len() >= 5 {
            commits.push(CommitInfo {
                sha: parts[0].to_string(),
                short_sha: parts[1].to_string(),
                subject: parts[2].to_string(),
                author: parts[3].to_string(),
                date: parts[4].to_string(),
            });
        }
    }
    Ok(commits)
}

/// List changed file paths between `from_sha` and `to_sha`.
pub async fn changed_files_in_range(
    repo_path: &Path,
    from_sha: Option<&str>,
    to_sha: &str,
) -> Result<Vec<String>> {
    let Some(from) = from_sha else {
        return Ok(Vec::new());
    };
    let range = format!("{}..{}", from, to_sha);
    let out = git_cmd(None)
        .args(["diff", "--name-only", &range])
        .current_dir(repo_path)
        .output()
        .await?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// Read a single file from a git commit/ref without modifying the working tree.
pub async fn show_file_at_ref(
    repo_path: &Path,
    git_ref: &str,
    rel_path: &str,
) -> Result<Option<String>> {
    let spec = format!("{}:{}", git_ref, rel_path);
    let out = git_cmd(None)
        .args(["show", &spec])
        .current_dir(repo_path)
        .output()
        .await?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()))
}

/// List direct file paths under `dir_rel_path` at a git commit/ref without modifying the working tree.
pub async fn list_dir_at_ref(
    repo_path: &Path,
    git_ref: &str,
    dir_rel_path: &str,
) -> Result<Vec<String>> {
    let path_arg = format!("{}/", dir_rel_path.trim_end_matches('/'));
    let out = git_cmd(None)
        .args(["ls-tree", "--name-only", git_ref, &path_arg])
        .current_dir(repo_path)
        .output()
        .await?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

pub async fn fetch_incoming(
    repo_path: &Path,
    branch: &str,
    ssh_key: Option<&Path>,
) -> Result<(usize, Vec<String>)> {
    fetch_branch(repo_path, branch, ssh_key).await?;
    let range = format!("HEAD..origin/{}", branch);
    let log = git_cmd(None)
        .args(["log", "--oneline", &range])
        .current_dir(repo_path)
        .output()
        .await?;
    if !log.status.success() {
        return Ok((0, Vec::new()));
    }
    let lines: Vec<String> = String::from_utf8_lossy(&log.stdout)
        .lines()
        .map(String::from)
        .collect();
    Ok((lines.len(), lines))
}

/// Advance the repository branch cleanly (fast-forward only) to `target_ref` (or `origin/<branch>`).
/// Returns `(target_full_sha, incoming_commit_lines)`.
pub async fn advance_to_ref(
    repo_path: &Path,
    branch: &str,
    target_ref: Option<&str>,
    ssh_key: Option<&Path>,
) -> Result<(String, Vec<String>)> {
    fetch_branch(repo_path, branch, ssh_key).await?;
    let head = current_sha(repo_path).await?;
    let remote_ref = format!("origin/{}", branch);
    let (remote_sha, _) = resolve_rev(repo_path, &remote_ref).await?;

    let (target_sha, target_short) = match target_ref {
        Some(rev) => resolve_rev(repo_path, rev).await?,
        None => resolve_rev(repo_path, &remote_ref).await?,
    };

    if target_ref.is_some() && !is_ancestor(repo_path, &target_sha, &remote_sha).await? {
        bail!(
            "target '{}' ({}) is not on branch 'origin/{}'",
            target_ref.unwrap_or(""),
            target_short,
            branch
        );
    }

    if !is_ancestor(repo_path, &head, &target_sha).await? {
        let head_short: String = head.chars().take(7).collect();
        bail!(
            "target {} is not ahead of current HEAD {} (fast-forward only; use `rollback` to revert images)",
            target_short,
            head_short
        );
    }

    let range = format!("{}..{}", head, target_sha);
    let log = git_cmd(None)
        .args(["log", "--reverse", "--oneline", &range])
        .current_dir(repo_path)
        .output()
        .await?;
    let lines: Vec<String> = if log.status.success() {
        String::from_utf8_lossy(&log.stdout)
            .lines()
            .map(String::from)
            .collect()
    } else {
        Vec::new()
    };

    if head != target_sha {
        let out = git_cmd(None)
            .args(["checkout", "-B", branch, &target_sha])
            .current_dir(repo_path)
            .output()
            .await?;
        if !out.status.success() {
            bail!(
                "git checkout -B {} {} failed: {}",
                branch,
                target_short,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    Ok((target_sha, lines))
}

pub async fn pull_ff_only(
    repo_path: &Path,
    branch: &str,
    ssh_key: Option<&Path>,
) -> Result<String> {
    let out = git_cmd(ssh_key)
        .args(["pull", "--ff-only", "origin", branch])
        .current_dir(repo_path)
        .output()
        .await?;
    if !out.status.success() {
        bail!(
            "git pull --ff-only failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.org")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.org")
            .output()
            .expect("git must execute");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn plan_inspection_and_advance_to_ref_work() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("origin.git");
        let work = tmp.path().join("work");
        let server = tmp.path().join("server");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        run_git(&bare, &["init", "--bare", "-b", "main"]);
        run_git(&work, &["init", "-b", "main"]);
        run_git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);

        std::fs::write(work.join("README.md"), "v1\n").unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "init v1"]);
        run_git(&work, &["push", "-u", "origin", "main"]);
        let c1 = run_git(&work, &["rev-parse", "HEAD"]);

        // Server clones at c1
        clone_repo(bare.to_str().unwrap(), Some("main"), &server, None)
            .await
            .unwrap();

        // Push c2 (migration) and c3 (deploy step)
        std::fs::create_dir_all(work.join("drizzle")).unwrap();
        std::fs::write(work.join("drizzle/0001.sql"), "SELECT 1;\n").unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "feat: add migration"]);
        let c2 = run_git(&work, &["rev-parse", "HEAD"]);

        std::fs::create_dir_all(work.join("deploy/steps")).unwrap();
        std::fs::write(
            work.join("deploy/steps/20261202-2000-seed.jsonc"),
            r#"{"description":"seed","run":[]}"#,
        )
        .unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "chore: add seed step"]);
        let c3 = run_git(&work, &["rev-parse", "HEAD"]);
        run_git(&work, &["push", "origin", "main"]);

        // Fetch on server and inspect without modifying working tree
        fetch_branch(&server, "main", None).await.unwrap();
        assert_eq!(local_behind_count(&server, Some(&c1), "main").await, 2);

        let commits = commits_in_range(&server, Some(&c1), &c3).await.unwrap();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].subject, "feat: add migration");
        assert_eq!(commits[1].subject, "chore: add seed step");

        let files = changed_files_in_range(&server, Some(&c1), &c3)
            .await
            .unwrap();
        assert!(files.iter().any(|f| f == "drizzle/0001.sql"));

        let steps = list_dir_at_ref(&server, &c3, "deploy/steps").await.unwrap();
        assert_eq!(steps, vec!["deploy/steps/20261202-2000-seed.jsonc"]);
        let content = show_file_at_ref(&server, &c3, "deploy/steps/20261202-2000-seed.jsonc")
            .await
            .unwrap()
            .unwrap();
        assert!(content.contains("seed"));

        // Advance specifically to c2 (--to c2)
        let (sha2, lines2) = advance_to_ref(&server, "main", Some(&c2), None)
            .await
            .unwrap();
        assert_eq!(sha2, c2);
        assert_eq!(lines2.len(), 1);
        assert_eq!(current_sha(&server).await.unwrap(), c2);
        assert_eq!(local_behind_count(&server, Some(&c2), "main").await, 1);

        // Attempting to go backwards to c1 fails cleanly
        assert!(advance_to_ref(&server, "main", Some(&c1), None)
            .await
            .is_err());

        // Advancing to latest (None -> origin/main) reaches c3 cleanly
        let (sha3, lines3) = advance_to_ref(&server, "main", None, None).await.unwrap();
        assert_eq!(sha3, c3);
        assert_eq!(lines3.len(), 1);
        assert_eq!(current_sha(&server).await.unwrap(), c3);
        assert_eq!(local_behind_count(&server, Some(&c3), "main").await, 0);
    }
}
