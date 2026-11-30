// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The agent skill: instructions for an agent working behind the broker,
//! shipped inside the binary so it always matches the CLI that installs it.

use std::path::{Path, PathBuf};

use super::LauncherError;

/// `skills/tokenless/SKILL.md`.
pub const SKILL_MD: &str = include_str!("../../../../skills/tokenless/SKILL.md");

/// The skill's directory name, which is also its `name`.
pub const SKILL_NAME: &str = "tokenless";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installed {
    Created,
    /// A link to the shared copy was made.
    Linked,
    Unchanged,
    Replaced,
    /// Another version was already there and is left as it is.
    Kept,
}

/// The agents whose skills folder differs, as `npx skills` lays them out:
/// Codex, like most other agents, reads `.agents/skills`, which holds the
/// one copy; Claude Code reads `.claude/skills`, which links to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    ClaudeCode,
    Codex,
}

impl Agent {
    pub fn name(self) -> &'static str {
        match self {
            Agent::ClaudeCode => "Claude Code",
            Agent::Codex => "Codex",
        }
    }

    /// Its skills folder in `base`: a project, or the home directory.
    pub fn skills_dir(self, base: &Path) -> PathBuf {
        let folder = match self {
            Agent::ClaudeCode => ".claude",
            Agent::Codex => ".agents",
        };
        base.join(folder).join("skills")
    }

    /// The agent `program` (a file name) starts, if it reads skills.
    pub fn of_program(program: &str) -> Option<Agent> {
        match program {
            "claude" => Some(Agent::ClaudeCode),
            "codex" => Some(Agent::Codex),
            _ => None,
        }
    }

    /// Whether it is set up for this user: `~/.claude` for Claude Code,
    /// `~/.codex` (its settings) for Codex. Not `~/.agents`, which other
    /// agents and this install create too.
    pub fn set_up(self, home: &Path) -> bool {
        let folder = match self {
            Agent::ClaudeCode => ".claude",
            Agent::Codex => ".codex",
        };
        home.join(folder).is_dir()
    }

    /// The skills folders it reads from `cwd`: in it and each folder above
    /// it, then the home directory's.
    pub fn dirs(self, cwd: &Path, home: Option<&Path>) -> Vec<PathBuf> {
        cwd.ancestors()
            .chain(home)
            .map(|base| self.skills_dir(base))
            .collect()
    }

    /// Whether it finds the skill from `cwd`, in any version.
    pub fn has_skill(self, cwd: &Path, home: Option<&Path>) -> bool {
        installed_in(&self.dirs(cwd, home))
    }
}

/// The home directory, for installing the skill for every project.
pub fn home() -> Result<PathBuf, LauncherError> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            LauncherError::config(
                "HOME is not set, so there is no skills directory to install into; pass --project or --dir <skills directory>",
            )
        })
}

/// Writes `<skills_dir>/tokenless/SKILL.md`. A different file
/// already there is only replaced with `force`, since it may hold local
/// edits.
pub fn install(skills_dir: &Path, force: bool) -> Result<(PathBuf, Installed), LauncherError> {
    let dir = skills_dir.join(SKILL_NAME);
    let path = dir.join("SKILL.md");
    let outcome = match std::fs::read_to_string(&path) {
        Ok(existing) if existing == SKILL_MD => return Ok((path, Installed::Unchanged)),
        Ok(_) if !force => {
            return Err(LauncherError::config(format!(
            "{} already exists and differs from this version's skill; pass --force to replace it",
            path.display()
        )))
        }
        Ok(_) => Installed::Replaced,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Installed::Created,
        Err(e) => {
            return Err(LauncherError::Io {
                context: format!("reading {}", path.display()),
                source: e,
            })
        }
    };
    std::fs::create_dir_all(&dir)
        .map_err(LauncherError::io(format!("creating {}", dir.display())))?;
    std::fs::write(&path, SKILL_MD)
        .map_err(LauncherError::io(format!("writing {}", path.display())))?;
    Ok((path, outcome))
}

/// Where [`install_for_agents`] put the skill, and for whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    pub agents: &'static str,
    pub path: PathBuf,
    pub outcome: Installed,
}

/// Installs the skill in `base` (the home directory, or a project) as
/// `npx skills add` does: the copy in `<base>/.agents/skills/tokenless`,
/// which Codex and most other agents read, and for Claude Code
/// (`claude_code`) `<base>/.claude/skills/tokenless` linked to it. `copy`
/// writes a second copy there instead, as happens anyway where no link can
/// be made.
///
/// Another version already in either place (from `npx skills`, an earlier
/// release, or edited) works, so it is kept without `force` and reported
/// as [`Installed::Kept`]; Claude Code is still linked to a kept shared
/// copy. `force` rewrites `SKILL.md` in a folder that holds other files
/// too, and never deletes them. When the shared copy cannot be written,
/// Claude Code still gets one of its own, as there is nothing to link to.
/// Returns what was placed with every failure, so a copy written before a
/// failure is still reported.
pub fn install_for_agents(
    base: &Path,
    claude_code: bool,
    copy: bool,
    force: bool,
) -> (Vec<Placed>, Vec<LauncherError>) {
    const SHARED: &str = "Codex and other agents";
    let skills = Agent::Codex.skills_dir(base);
    let path = skills.join(SKILL_NAME).join("SKILL.md");
    let mut placed = Vec::new();
    let mut failed = Vec::new();
    if !force && std::fs::read_to_string(&path).is_ok_and(|c| c != SKILL_MD) {
        placed.push(Placed {
            agents: SHARED,
            path,
            outcome: Installed::Kept,
        });
    } else {
        match install(&skills, force) {
            Ok((path, outcome)) => placed.push(Placed {
                agents: SHARED,
                path,
                outcome,
            }),
            Err(e) => failed.push(e),
        }
    }
    if claude_code {
        let shared_failed = placed.is_empty();
        let shared_current = placed.first().is_some_and(|p| p.outcome != Installed::Kept);
        match place_for_claude_code(base, copy || shared_failed, force, shared_current) {
            Ok(p) => placed.push(p),
            Err(e) => failed.push(e),
        }
    }
    (placed, failed)
}

/// What is at Claude Code's skill folder before installing.
enum Existing {
    Nothing,
    /// The shared copy itself, reached through a linked parent folder
    /// (`.claude/skills` linking to `.agents/skills`), so Claude Code
    /// already reads it.
    Shared,
    /// A link to the shared copy, as [`install_for_agents`] makes it.
    OurLink,
    /// A link somewhere else; `works` when a `SKILL.md` is there, so a
    /// dangling one loses nothing when replaced, `same` when that is this
    /// version's.
    Link {
        works: bool,
        same: bool,
    },
    /// A folder of its own: `skill` when it holds a `SKILL.md`, `same` when
    /// that is this version's, `alone` when nothing else is in it, so
    /// removing it loses nothing.
    Copy {
        skill: bool,
        same: bool,
        alone: bool,
    },
    /// A file where the folder belongs.
    File,
}

/// Whether `a` and `b` are the same folder once links are followed.
fn same_place(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn existing(link: &Path, shared: &Path) -> Result<Existing, LauncherError> {
    let meta = match std::fs::symlink_metadata(link) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Existing::Nothing),
        Err(e) => return Err(LauncherError::io(format!("checking {}", link.display()))(e)),
    };
    let skill = link.join("SKILL.md").is_file();
    let same = || std::fs::read_to_string(link.join("SKILL.md")).is_ok_and(|c| c == SKILL_MD);
    if meta.file_type().is_symlink() {
        return Ok(if same_place(link, shared) {
            Existing::OurLink
        } else {
            Existing::Link {
                works: skill,
                same: same(),
            }
        });
    }
    if same_place(link, shared) {
        return Ok(Existing::Shared);
    }
    if !meta.is_dir() {
        return Ok(Existing::File);
    }
    // Finder's .DS_Store is not something anyone would miss.
    let alone = std::fs::read_dir(link)
        .map_err(LauncherError::io(format!("reading {}", link.display())))?
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .all(|name| name == "SKILL.md" || name == ".DS_Store");
    Ok(Existing::Copy {
        skill,
        same: same(),
        alone,
    })
}

/// What Claude Code got from a link to the shared copy that was already
/// there: this version, or the other one the shared copy kept.
fn linked(shared_current: bool) -> Installed {
    if shared_current {
        Installed::Unchanged
    } else {
        Installed::Kept
    }
}

/// Places Claude Code's skill; `shared_current` when the shared copy is
/// this version, so linking to it never trades this version for another.
fn place_for_claude_code(
    base: &Path,
    copy: bool,
    force: bool,
    shared_current: bool,
) -> Result<Placed, LauncherError> {
    let shared = Agent::Codex.skills_dir(base).join(SKILL_NAME);
    let skills = Agent::ClaudeCode.skills_dir(base);
    let link = skills.join(SKILL_NAME);
    // Relative, as `npx skills` links it, so it holds if the folder moves.
    let relative = Path::new("..")
        .join("..")
        .join(".agents")
        .join("skills")
        .join(SKILL_NAME);
    let placed = |path: PathBuf, outcome| Placed {
        agents: Agent::ClaudeCode.name(),
        path,
        outcome,
    };
    let found = existing(&link, &shared)?;
    match (&found, copy) {
        // Removing it would delete the shared copy. Claude Code reads
        // whichever version that is, so a kept one is reported as kept.
        (Existing::Shared, _) => return Ok(placed(link.join("SKILL.md"), linked(shared_current))),
        (Existing::OurLink, false) => return Ok(placed(link, linked(shared_current))),
        // Someone's own link to this version, which there is no reason
        // to swap for ours.
        (Existing::Link { same: true, .. }, false) => {
            return Ok(placed(link.join("SKILL.md"), Installed::Unchanged))
        }
        // Up to date: the other files in it stay, and a shared copy of
        // another version is no reason to give it up.
        (
            Existing::Copy {
                same: true, alone, ..
            },
            _,
        ) if copy || !alone || !shared_current => {
            return Ok(placed(link.join("SKILL.md"), Installed::Unchanged))
        }
        // Another version, which works.
        (
            Existing::Copy {
                skill: true,
                same: false,
                ..
            }
            | Existing::Link {
                works: true,
                same: false,
            },
            _,
        ) if !force => return Ok(placed(link.join("SKILL.md"), Installed::Kept)),
        (Existing::File, _) if !force => {
            return Err(LauncherError::config(format!(
                "{} is a file, not a skill folder; pass --force to replace it",
                link.display()
            )))
        }
        // Where other files would be lost, only SKILL.md is written.
        (
            Existing::Copy {
                skill,
                alone: false,
                ..
            },
            _,
        ) => {
            let (path, _) = install(&skills, true)?;
            let outcome = if *skill {
                Installed::Replaced
            } else {
                Installed::Created
            };
            return Ok(placed(path, outcome));
        }
        _ => {}
    }
    // Only what --force overwrote counts as replaced: an old copy of this
    // version, an empty folder, a dangling link, or the link swapped for a
    // copy, loses nothing.
    let overwritten = matches!(
        found,
        Existing::Copy {
            skill: true,
            same: false,
            ..
        } | Existing::Link {
            works: true,
            same: false
        } | Existing::File
    );
    if !matches!(found, Existing::Nothing) {
        remove(&link)?;
    }
    if !copy {
        std::fs::create_dir_all(&skills)
            .map_err(LauncherError::io(format!("creating {}", skills.display())))?;
        if link_to(&shared, &link, &relative)? {
            let outcome = if overwritten {
                Installed::Replaced
            } else {
                Installed::Linked
            };
            return Ok(placed(link, outcome));
        }
    }
    let (path, outcome) = install(&skills, true)?;
    let outcome = if overwritten {
        Installed::Replaced
    } else {
        outcome
    };
    Ok(placed(path, outcome))
}

/// Removes a link, a file, or a folder [`existing`] found holding nothing
/// but `SKILL.md` (or nothing at all).
fn remove(path: &Path) -> Result<(), LauncherError> {
    let removed = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        _ => std::fs::remove_file(path),
    };
    removed.map_err(LauncherError::io(format!("replacing {}", path.display())))
}

/// Links `link` to `shared`: relatively where that leads there, else by
/// its full path (a linked `.claude` folder puts the link elsewhere).
/// False when no link can be made, so the caller copies instead.
fn link_to(shared: &Path, link: &Path, relative: &Path) -> Result<bool, LauncherError> {
    let Ok(full) = std::fs::canonicalize(shared) else {
        return Ok(false);
    };
    for target in [relative, full.as_path()] {
        if make_link(target, link).is_err() {
            return Ok(false);
        }
        if same_place(link, shared) {
            return Ok(true);
        }
        remove(link)?;
    }
    Ok(false)
}

#[cfg(unix)]
fn make_link(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

/// Windows needs a privilege for links, so the skill is copied there.
#[cfg(not(unix))]
fn make_link(_target: &Path, _link: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Whether any of `dirs` holds the skill: this version's or another (an
/// older one, a newer one from `npx skills`, or a copy with local edits,
/// all of which work).
pub fn installed_in(dirs: &[PathBuf]) -> bool {
    dirs.iter()
        .any(|dir| dir.join(SKILL_NAME).join("SKILL.md").is_file())
}

/// What to say before running `program` when it is an agent that would
/// read the skill and none is installed where it looks.
pub fn missing_hint(program: &str, cwd: &Path, home: Option<&Path>) -> Option<String> {
    let agent = Agent::of_program(program)?;
    (!agent.has_skill(cwd, home)).then(|| {
        format!(
            "the tokenless skill isn't installed for {}, so it won't know how to use placeholders or read the proxy's errors. Install it with: {}",
            agent.name(),
            install_command(agent, home)
        )
    })
}

/// The `skill --install` that places the skill for `agent`. A plain one
/// leaves Claude Code out where only Codex is set up, so there it takes
/// `--copy`, which makes Claude Code's folder.
fn install_command(agent: Agent, home: Option<&Path>) -> &'static str {
    let codex_only = home.is_some_and(|h| !Agent::ClaudeCode.set_up(h) && Agent::Codex.set_up(h));
    if agent == Agent::ClaudeCode && codex_only {
        "tokenless skill --install --copy"
    } else {
        "tokenless skill --install"
    }
}

/// The agents set up for this user that find no copy of the skill from
/// `cwd`, which `tokenless login` offers to install it for. Empty without a
/// home directory.
pub fn install_offer(cwd: &Path, home: Option<&Path>) -> Vec<Agent> {
    let Some(home) = home else {
        return Vec::new();
    };
    [Agent::ClaudeCode, Agent::Codex]
        .into_iter()
        .filter(|a| a.set_up(home) && !a.has_skill(cwd, Some(home)))
        .collect()
}

/// Installs the skill in `home` for the `agents` [`install_offer`] asked
/// about and nothing else.
pub fn install_offered(home: &Path, agents: &[Agent]) -> (Vec<Placed>, Vec<LauncherError>) {
    install_for_agents(home, agents.contains(&Agent::ClaudeCode), false, false)
}

/// Reads a yes/no answer to `question` from `input`, writing the question
/// to `output`. An empty answer is yes.
pub fn ask_yes(
    question: &str,
    input: &mut impl std::io::BufRead,
    output: &mut impl std::io::Write,
) -> std::io::Result<bool> {
    loop {
        write!(output, "{question} [Y/n] ")?;
        output.flush()?;
        let mut answer = String::new();
        if input.read_line(&mut answer)? == 0 {
            return Ok(false);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "" | "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`install_for_agents`], which must place everything it is asked to.
    fn installed(base: &Path, claude_code: bool, copy: bool, force: bool) -> Vec<Placed> {
        let (placed, e) = install_for_agents(base, claude_code, copy, force);
        assert!(e.is_empty(), "{e:?} after {placed:?}");
        placed
    }

    #[test]
    fn accepting_the_offer_for_codex_leaves_claude_codes_older_copy_alone() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let old = home.join(".claude/skills/tokenless/SKILL.md");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, "an older version").unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let offered = install_offer(home, Some(home));
        assert_eq!(offered, vec![Agent::Codex]);

        let (placed, e) = install_offered(home, &offered);
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(placed.len(), 1, "{placed:?}");
        assert_eq!(placed[0].outcome, Installed::Created);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "an older version");
        assert!(install_offer(home, Some(home)).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn another_shared_version_is_kept_and_claude_code_is_linked_to_it() {
        // `npx skills add` without Claude Code picked, or an older release,
        // left another version where Codex reads it.
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let shared = home.join(".agents/skills/tokenless/SKILL.md");
        let link = home.join(".claude/skills/tokenless");
        std::fs::create_dir_all(shared.parent().unwrap()).unwrap();
        std::fs::write(&shared, "from npx skills").unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();

        // Login offers it for Claude Code only, and accepting keeps
        // Codex's copy and links Claude Code to it.
        let offered = install_offer(home, Some(home));
        assert_eq!(offered, vec![Agent::ClaudeCode]);
        let (placed, e) = install_offered(home, &offered);
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(placed[0].outcome, Installed::Kept);
        assert_eq!(placed[1].outcome, Installed::Linked);
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), "from npx skills");
        assert_eq!(
            std::fs::read_to_string(link.join("SKILL.md")).unwrap(),
            "from npx skills"
        );
        assert!(install_offer(home, Some(home)).is_empty());

        // So does `skill --install`, which says it kept it.
        std::fs::remove_file(&link).unwrap();
        let placed = installed(home, true, false, false);
        assert_eq!(placed[0].outcome, Installed::Kept);
        assert_eq!(placed[1].outcome, Installed::Linked);
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), "from npx skills");

        // Linked already, Claude Code still reads the kept version, and
        // is not reported as up to date.
        let placed = installed(home, true, false, false);
        assert_eq!(placed[0].outcome, Installed::Kept);
        assert_eq!(placed[1].outcome, Installed::Kept);

        // --force brings both to this version.
        let placed = installed(home, true, false, true);
        assert_eq!(placed[0].outcome, Installed::Replaced);
        assert_eq!(placed[1].outcome, Installed::Unchanged);
        assert_eq!(
            std::fs::read_to_string(link.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_claude_skills_folder_linked_to_the_shared_one_is_left_alone() {
        // `ln -s ../.agents/skills .claude/skills`, a common way to share
        // skills: Claude Code already reads the shared copy, and replacing
        // its folder would delete that copy.
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        std::fs::create_dir_all(home.join(".agents/skills")).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::os::unix::fs::symlink("../.agents/skills", home.join(".claude/skills")).unwrap();
        for copy in [false, true] {
            let placed = installed(home, true, copy, false);
            assert_eq!(placed[1].outcome, Installed::Unchanged, "{placed:?}");
            let shared = home.join(".agents/skills/tokenless");
            assert!(std::fs::symlink_metadata(&shared).unwrap().is_dir());
            assert_eq!(
                std::fs::read_to_string(shared.join("SKILL.md")).unwrap(),
                SKILL_MD
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_claude_folder_gets_a_link_that_leads_to_the_shared_copy() {
        // `~/.claude` linked into a dotfiles checkout: the relative link
        // would lead into the checkout, so it links by the full path.
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let dotfiles = root.path().join("dotfiles").join("claude");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&dotfiles).unwrap();
        std::os::unix::fs::symlink(&dotfiles, home.join(".claude")).unwrap();
        let placed = installed(&home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Linked, "{placed:?}");
        let link = home.join(".claude/skills/tokenless");
        assert_eq!(
            std::fs::read_to_string(link.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
        assert!(same_place(&link, &home.join(".agents/skills/tokenless")));
        // And it is then up to date.
        let again = installed(&home, true, false, false);
        assert_eq!(again[1].outcome, Installed::Unchanged, "{again:?}");

        // Our relative link left dangling is replaced without --force.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("../../.agents/skills/tokenless", &link).unwrap();
        let placed = installed(&home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Linked, "{placed:?}");
        assert!(same_place(&link, &home.join(".agents/skills/tokenless")));
    }

    /// Whether the hint for Claude Code, from a folder with no skill, ends
    /// with `command` (newline-terminated).
    fn hint_names(home: &Path, command: &str) -> bool {
        let empty = tempfile::tempdir().unwrap();
        let hint = missing_hint("claude", empty.path(), Some(home)).unwrap();
        format!("{hint}\n").ends_with(&format!(": {command}"))
    }

    #[cfg(unix)]
    #[test]
    fn a_link_of_their_own_to_this_version_is_left_up_to_date() {
        // Claude Code's folder links to a checkout holding this version.
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let theirs = home.join("src/tokenless/skills/tokenless");
        std::fs::create_dir_all(&theirs).unwrap();
        std::fs::write(theirs.join("SKILL.md"), SKILL_MD).unwrap();
        let link = home.join(".claude/skills/tokenless");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&theirs, &link).unwrap();

        let placed = installed(home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Unchanged, "{placed:?}");
        assert!(same_place(&link, &theirs));
        // Even --force keeps it: it already is this version.
        let placed = installed(home, true, false, true);
        assert_eq!(placed[1].outcome, Installed::Unchanged, "{placed:?}");
        assert!(same_place(&link, &theirs));

        // With --copy, their link gives way to the copy asked for; what it
        // points to stays.
        let placed = installed(home, true, true, false);
        assert_eq!(placed[1].outcome, Installed::Created, "{placed:?}");
        assert!(!std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(link.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
        assert_eq!(
            std::fs::read_to_string(theirs.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
        std::fs::remove_dir_all(&link).unwrap();
        std::os::unix::fs::symlink(&theirs, &link).unwrap();

        // Another version behind it is kept, and --force replaces it.
        std::fs::write(theirs.join("SKILL.md"), "edited").unwrap();
        let placed = installed(home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Kept, "{placed:?}");
        let placed = installed(home, true, false, true);
        assert_eq!(placed[1].outcome, Installed::Replaced, "{placed:?}");
        assert!(same_place(&link, &home.join(".agents/skills/tokenless")));
    }

    #[test]
    fn claude_code_gets_its_own_copy_when_the_shared_one_cannot_be_written() {
        // `.agents` is a file, so nothing can go under it.
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        std::fs::write(home.join(".agents"), "not a folder").unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();

        let (placed, failed) = install_for_agents(home, true, false, false);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(placed.len(), 1, "{placed:?}");
        assert_eq!(placed[0].agents, Agent::ClaudeCode.name());
        assert_eq!(placed[0].outcome, Installed::Created);
        assert_eq!(
            std::fs::read_to_string(home.join(".claude/skills/tokenless/SKILL.md")).unwrap(),
            SKILL_MD
        );
        // Without Claude Code there is only the failure.
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join(".agents"), "not a folder").unwrap();
        let (placed, failed) = install_for_agents(other.path(), false, false, false);
        assert!(
            placed.is_empty() && failed.len() == 1,
            "{placed:?} {failed:?}"
        );
    }

    #[test]
    fn the_hint_names_the_agent_that_would_miss_the_skill() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let project = root.path().join("work").join("repo");
        let nested = project.join("src");
        std::fs::create_dir_all(&nested).unwrap();
        let hint = missing_hint("claude", &nested, Some(&home)).unwrap();
        assert!(hint.contains("for Claude Code"), "{hint}");
        let hint = missing_hint("codex", &nested, Some(&home)).unwrap();
        assert!(hint.contains("for Codex"), "{hint}");
        // Other programs never get it, so `run -- curl` stays quiet.
        assert!(missing_hint("curl", &nested, Some(&home)).is_none());

        // In the project, from a folder inside it: each agent in its folder.
        install(&project.join(".agents").join("skills"), false).unwrap();
        assert!(missing_hint("codex", &nested, Some(&home)).is_none());
        assert!(missing_hint("claude", &nested, Some(&home)).is_some());
        install(&project.join(".claude").join("skills"), false).unwrap();
        assert!(missing_hint("claude", &nested, Some(&home)).is_none());
        assert!(missing_hint("claude", &root.path().join("work"), Some(&home)).is_some());

        // Where only Codex is set up, a plain install leaves Claude Code
        // out, so the hint names the one that does not.
        assert!(hint_names(&home, "tokenless skill --install\n"));
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        assert!(hint_names(&home, "tokenless skill --install --copy\n"));
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        assert!(hint_names(&home, "tokenless skill --install\n"));

        // Personal skills, in any version.
        let personal = home.join(".claude").join("skills").join(SKILL_NAME);
        std::fs::create_dir_all(&personal).unwrap();
        std::fs::write(personal.join("SKILL.md"), "an older version").unwrap();
        assert!(missing_hint("claude", &root.path().join("work"), Some(&home)).is_none());
    }

    #[test]
    fn login_offers_the_install_to_the_agents_set_up_without_it() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let cwd = root.path().join("work");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        assert!(install_offer(&cwd, Some(&home)).is_empty(), "no agent here");
        assert!(install_offer(&cwd, None).is_empty());
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        assert_eq!(install_offer(&cwd, Some(&home)), [Agent::ClaudeCode]);
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        assert_eq!(
            install_offer(&cwd, Some(&home)),
            [Agent::ClaudeCode, Agent::Codex]
        );
        installed(&home, true, false, false);
        assert!(install_offer(&cwd, Some(&home)).is_empty());
    }

    #[test]
    fn it_is_installed_as_npx_skills_lays_it_out() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let shared = home.join(".agents/skills/tokenless/SKILL.md");
        let link = home.join(".claude/skills/tokenless");

        let placed = installed(home, true, false, false);
        assert_eq!(placed.len(), 2);
        assert_eq!(placed[0].path, shared);
        assert_eq!(placed[0].outcome, Installed::Created);
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), SKILL_MD);
        // Claude Code reads it through the link, as `npx skills` makes it.
        assert_eq!(
            std::fs::read_to_string(link.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
        #[cfg(unix)]
        {
            assert_eq!(placed[1].outcome, Installed::Linked);
            assert_eq!(
                std::fs::read_link(&link).unwrap(),
                Path::new("../../.agents/skills/tokenless")
            );
        }

        // Again: nothing to do.
        let again = installed(home, true, false, false);
        assert!(
            again.iter().all(|p| p.outcome == Installed::Unchanged),
            "{again:?}"
        );

        // Without Claude Code, only the shared copy.
        let bare = tempfile::tempdir().unwrap();
        let placed = installed(bare.path(), false, false, false);
        assert_eq!(placed.len(), 1);
        assert!(!bare.path().join(".claude").exists());
    }

    #[test]
    fn force_never_deletes_files_added_to_claude_codes_folder() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let dir = home.join(".claude/skills/tokenless");
        std::fs::create_dir_all(dir.join("references")).unwrap();
        std::fs::write(dir.join("notes.md"), "mine").unwrap();
        std::fs::write(dir.join("references/api.md"), "mine too").unwrap();

        for copy in [false, true] {
            std::fs::write(dir.join("SKILL.md"), "an older version").unwrap();
            let placed = installed(home, true, copy, true);
            assert_eq!(placed[1].outcome, Installed::Replaced, "{placed:?}");
            assert!(std::fs::symlink_metadata(&dir).unwrap().is_dir());
            assert_eq!(
                std::fs::read_to_string(dir.join("SKILL.md")).unwrap(),
                SKILL_MD
            );
            assert_eq!(
                std::fs::read_to_string(dir.join("notes.md")).unwrap(),
                "mine"
            );
            assert_eq!(
                std::fs::read_to_string(dir.join("references/api.md")).unwrap(),
                "mine too"
            );
        }
        // Up to date now, and still left as a folder of its own.
        let placed = installed(home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Unchanged);
        assert!(dir.join("notes.md").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_of_this_version_with_a_ds_store_still_becomes_the_link() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let dir = home.join(".claude/skills/tokenless");
        install(&home.join(".claude/skills"), false).unwrap();
        std::fs::write(dir.join(".DS_Store"), [0u8; 8]).unwrap();
        let placed = installed(home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Linked, "{placed:?}");
        assert!(std::fs::symlink_metadata(&dir)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn installing_for_claude_code_does_not_make_codex_look_set_up() {
        // The shared copy creates ~/.agents, which other agents use too.
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        installed(home, true, false, false);
        assert!(home.join(".agents/skills/tokenless/SKILL.md").is_file());
        assert!(Agent::ClaudeCode.set_up(home));
        assert!(!Agent::Codex.set_up(home));
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        assert!(Agent::Codex.set_up(home));
    }

    #[cfg(unix)]
    #[test]
    fn a_claude_code_folder_without_a_skill_gets_one_without_force() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let dir = home.join(".claude/skills/tokenless");
        let has_it = || Agent::ClaudeCode.has_skill(home, Some(home));

        // Empty, or only a .DS_Store: it becomes the link.
        for leftover in [None, Some(".DS_Store")] {
            let _ = std::fs::remove_file(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            if let Some(name) = leftover {
                std::fs::write(dir.join(name), [0u8; 8]).unwrap();
            }
            let placed = installed(home, true, false, false);
            assert_eq!(placed[1].outcome, Installed::Linked, "{placed:?}");
            assert!(has_it());
        }

        // A dangling link of someone's own is replaced too.
        std::fs::remove_file(&dir).unwrap();
        std::os::unix::fs::symlink(home.join("gone"), &dir).unwrap();
        let placed = installed(home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Linked, "{placed:?}");
        assert!(has_it());

        // Other files and no SKILL.md: it is written next to them.
        std::fs::remove_file(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notes.md"), "mine").unwrap();
        let placed = installed(home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Created, "{placed:?}");
        assert_eq!(
            std::fs::read_to_string(dir.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("notes.md")).unwrap(),
            "mine"
        );
    }

    #[test]
    fn a_current_copy_is_not_traded_for_a_link_to_another_shared_version() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let shared = home.join(".agents/skills/tokenless/SKILL.md");
        std::fs::create_dir_all(shared.parent().unwrap()).unwrap();
        std::fs::write(&shared, "an older version").unwrap();
        install(&home.join(".claude/skills"), false).unwrap();
        let dir = home.join(".claude/skills/tokenless");

        let placed = installed(home, true, false, false);
        assert_eq!(placed[0].outcome, Installed::Kept);
        assert_eq!(placed[1].outcome, Installed::Unchanged);
        assert!(!std::fs::symlink_metadata(&dir)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(dir.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_old_copy_for_claude_code_becomes_the_link_and_edits_need_force() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let link = home.join(".claude/skills/tokenless");

        // A copy of this version, as `skill --install` used to write it,
        // is replaced by the link: nothing is lost.
        install(&home.join(".claude/skills"), false).unwrap();
        let placed = installed(home, true, false, false);
        assert_eq!(placed[1].outcome, Installed::Linked);
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());

        // An older or edited copy works, so it is kept, without failing,
        // and only replaced with --force.
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir_all(&link).unwrap();
        std::fs::write(link.join("SKILL.md"), "my edits").unwrap();
        let placed = installed(home, true, false, false);
        assert_eq!(placed[0].outcome, Installed::Unchanged);
        assert_eq!(placed[1].outcome, Installed::Kept);
        assert_eq!(
            std::fs::read_to_string(link.join("SKILL.md")).unwrap(),
            "my edits"
        );
        let placed = installed(home, true, false, true);
        assert_eq!(placed[1].outcome, Installed::Replaced);
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());

        // --copy turns the link into a copy, and is then up to date.
        let placed = installed(home, true, true, false);
        assert_eq!(placed[1].outcome, Installed::Created);
        assert!(std::fs::symlink_metadata(&link).unwrap().is_dir());
        assert_eq!(
            std::fs::read_to_string(link.join("SKILL.md")).unwrap(),
            SKILL_MD
        );
        let placed = installed(home, true, true, false);
        assert_eq!(placed[1].outcome, Installed::Unchanged);
    }

    #[test]
    fn ask_yes_defaults_to_yes_and_asks_again_on_anything_else() {
        let ask = |typed: &str| {
            let mut out = Vec::new();
            let yes = ask_yes("Install?", &mut typed.as_bytes(), &mut out).unwrap();
            (yes, String::from_utf8(out).unwrap())
        };
        assert!(ask("\n").0);
        assert!(ask("Y\n").0);
        assert!(!ask("no\n").0);
        let (yes, out) = ask("maybe\nn\n");
        assert!(!yes);
        assert_eq!(out.matches("Install? [Y/n] ").count(), 2);
        // End of input is no.
        assert!(!ask("").0);
    }

    #[test]
    fn the_skill_has_frontmatter_naming_it() {
        let front = SKILL_MD
            .strip_prefix("---\n")
            .and_then(|rest| rest.split_once("\n---\n"))
            .map(|(front, _)| front)
            .expect("SKILL.md starts with a frontmatter block");
        assert!(
            front.lines().any(|l| l == format!("name: {SKILL_NAME}")),
            "{front}"
        );
        // `npx skills add gotempsh/tokenless` finds skills/<name>/SKILL.md
        // and only accepts lowercase names with hyphens.
        assert!(
            SKILL_NAME
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{SKILL_NAME}"
        );
        let description = front
            .lines()
            .find_map(|l| l.strip_prefix("description: "))
            .expect("a description");
        assert!(
            description.len() <= 1024,
            "descriptions are capped at 1024 characters"
        );
        assert!(SKILL_MD.contains("cb://"));
    }

    #[test]
    fn the_skill_covers_services_without_placeholders() {
        // Templates create no placeholders, so the common case is a service
        // with none: the skill must say what to do then, quote the error a
        // `cb://` reference to it gets, and point at where an admin adds one.
        assert!(SKILL_MD.contains("lists none (the usual case)"));
        assert!(SKILL_MD.contains("has no placeholder for"));
        assert!(SKILL_MD.contains("Services → Placeholders"));
        assert!(SKILL_MD.contains("## 5. MCP servers through the gateway"));
    }

    #[test]
    fn the_skill_checks_bundle_rules_before_reusing_a_service() {
        let instructions = SKILL_MD.split_whitespace().collect::<Vec<_>>().join(" ");
        for requirement in [
            "`expires_at` against the current time before reuse",
            "At or after that timestamp, report the credential as expired",
            "GET /bundles/<bundle-id>",
            "GET /rules/<rule-id>",
            "Inspect every enabled rule in the bundle, including other credentials",
            "If top matches send different credentials, the proxy returns 403",
            "check only the selected rule’s `allow.mcp_tools`",
            "There is no fallback after a tool refusal",
            "report the scope as unverified",
        ] {
            assert!(instructions.contains(requirement), "missing: {requirement}");
        }
    }

    #[test]
    fn onboarding_checks_running_sessions_after_the_bundle_changes() {
        let instructions = SKILL_MD
            .split("## 1. See what you can reach")
            .next()
            .unwrap();
        let instructions = instructions
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for step in [
            "configured for newly minted bundle sessions",
            "It can still show a revoked session",
            "fresh broker discovery omits the remaining request budget",
            "Without a live outcome, report the configured grant and leave workload access unverified",
            "run `tokenless session info --json` inside that workload",
            "compare the current time with `grant_expires_at`",
            "exclude the rule and repeat rule selection",
            "original `--request-limit`",
            "carry forward only the remaining allowance",
            "leave the workload in place",
            "report effective access for that request as unverified",
        ] {
            assert!(instructions.contains(step), "missing: {step}");
        }
    }

    #[test]
    fn the_skill_moves_keys_into_a_vault_without_seeing_them() {
        // Outside the broker the skill is what suggests tokenless when a key
        // comes up, so its description must say when, and the section must
        // keep the key away from the agent.
        let description = SKILL_MD
            .lines()
            .find_map(|l| l.strip_prefix("description: "))
            .expect("a description");
        assert!(
            description.contains("TOKENLESS_PROXY is not set"),
            "{description}"
        );
        assert!(SKILL_MD.contains("## 6. Not behind tokenless yet"));
        assert!(SKILL_MD
            .contains("Never ask for the key, read it from a file or an environment variable"));
        assert!(SKILL_MD.contains("suggest they revoke it"));
    }

    #[test]
    fn the_skill_connects_a_machine_to_a_teams_server() {
        // With a shared control plane the agent must not start another one,
        // must sign the person in as themselves rather than the default
        // admin, and must enrol a proxy on this machine even when a non-admin
        // can't use `proxy add`.
        let description = SKILL_MD
            .lines()
            .find_map(|l| l.strip_prefix("description: "))
            .expect("a description");
        assert!(
            description.contains("a team's tokenless server"),
            "{description}"
        );
        assert!(SKILL_MD.contains("### On a team's server"));
        assert!(SKILL_MD.contains("Then don't start another"));
        assert!(SKILL_MD.contains("tokenless login --username <their username>"));
        assert!(SKILL_MD.contains("only an admin can see proxies"));
        assert!(SKILL_MD.contains("tokenless node join --control-url"));
    }

    #[test]
    fn install_creates_then_keeps_local_edits_unless_forced() {
        let dir = tempfile::tempdir().unwrap();
        let (path, outcome) = install(dir.path(), false).unwrap();
        assert_eq!(outcome, Installed::Created);
        assert_eq!(path, dir.path().join("tokenless").join("SKILL.md"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SKILL_MD);
        assert_eq!(install(dir.path(), false).unwrap().1, Installed::Unchanged);

        std::fs::write(&path, "local edits").unwrap();
        let e = install(dir.path(), false).unwrap_err().to_string();
        assert!(e.contains("pass --force"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "local edits");
        assert_eq!(install(dir.path(), true).unwrap().1, Installed::Replaced);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SKILL_MD);
    }
}
