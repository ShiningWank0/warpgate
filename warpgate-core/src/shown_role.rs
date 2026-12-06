//! What a chat post about a role request shows of the role: its targets
//! (which of them the requester can reach already), what may run on them,
//! whether secrets are shown unmasked, the heavy mark and the description. The post's approve button carries a digest of it
//! ([`ShownRole::digest`]); an approval from a post whose digest no longer
//! matches the role is refused, because the approver did not see what they
//! would grant.

use std::collections::HashSet;

use data_encoding::HEXLOWER;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use sha2::{Digest, Sha256};
use warpgate_common::{RoleId, TargetId, UserId};
use warpgate_db_entities::{
    RegisteredCommand, Role, RoleCommand, Target, TargetRoleAssignment, UserRoleAssignment,
};
use warpgate_named_ops::command::{ArgTemplate, Command};

/// Characters in a digest: 128 bits in lower-case hex
pub const DIGEST_CHARS: usize = 32;

/// A registered command as an administrator defined it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownCommand {
    pub name: String,
    pub program: String,
    pub args: String,
    pub params: String,
}

impl ShownCommand {
    /// The command line Warpgate runs, with each parameter as a
    /// `{name}` placeholder, and each parameter with its type (what a value
    /// must be). `None` when the definition does not parse: such a command
    /// runs nothing.
    pub fn line(&self) -> Option<(String, Vec<String>)> {
        let command = Command::parse(&self.name, &self.program, &self.args, &self.params).ok()?;
        let mut line = command.program.clone();
        for arg in &command.args {
            line.push(' ');
            match arg {
                ArgTemplate::Literal(text) => line.push_str(text),
                ArgTemplate::Value { prefix, param } => {
                    line.push_str(prefix);
                    line.push('{');
                    line.push_str(command.params.get(*param).map_or("?", |p| p.name.as_str()));
                    line.push('}');
                }
            }
        }
        let params = command
            .params
            .iter()
            .map(|p| format!("{} = {}", p.name, p.kind))
            .collect();
        Some((line, params))
    }
}

/// What a post shows about the requested role, for one requester. Built in a
/// canonical form: targets sorted by name, commands by name (and the rest of
/// their definition), and no commands when the role allows any command,
/// since the post does not show them then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownRole {
    pub name: String,
    pub description: String,
    pub targets: Vec<String>,
    /// The targets the requester can reach already through another role
    /// (shown apart from the new ones); a subset of `targets`
    pub reachable: Vec<String>,
    pub any_command: bool,
    pub secrets_unmasked: bool,
    pub heavy: bool,
    pub commands: Vec<ShownCommand>,
}

fn put(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

impl ShownRole {
    pub fn new(
        role: &Role::Model,
        mut targets: Vec<String>,
        mut reachable: Vec<String>,
        mut commands: Vec<ShownCommand>,
    ) -> Self {
        targets.sort();
        targets.dedup();
        reachable.retain(|t| targets.binary_search(t).is_ok());
        reachable.sort();
        reachable.dedup();
        if role.any_command {
            commands.clear();
        }
        commands.sort_by(|a, b| {
            (&a.name, &a.program, &a.args, &a.params)
                .cmp(&(&b.name, &b.program, &b.args, &b.params))
        });
        Self {
            name: role.name.clone(),
            description: role.description.clone(),
            targets,
            reachable,
            any_command: role.any_command,
            secrets_unmasked: role.secrets_unmasked,
            heavy: role.heavy(),
            commands,
        }
    }

    /// The targets that are new for the requester, sorted by name
    pub fn new_targets(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|t| self.reachable.binary_search(t).is_err())
            .cloned()
            .collect()
    }

    /// A digest of everything shown, in [`DIGEST_CHARS`] lower-case hex
    /// characters: the first 128 bits of SHA-256 over an unambiguous
    /// encoding (every string and list prefixed with its length).
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        put(&mut h, b"warpgate shown role v1");
        put(&mut h, self.name.as_bytes());
        put(&mut h, self.description.as_bytes());
        h.update((self.targets.len() as u64).to_le_bytes());
        for target in &self.targets {
            put(&mut h, target.as_bytes());
        }
        h.update((self.reachable.len() as u64).to_le_bytes());
        for target in &self.reachable {
            put(&mut h, target.as_bytes());
        }
        h.update([
            u8::from(self.any_command),
            u8::from(self.secrets_unmasked),
            u8::from(self.heavy),
        ]);
        h.update((self.commands.len() as u64).to_le_bytes());
        for c in &self.commands {
            put(&mut h, c.name.as_bytes());
            put(&mut h, c.program.as_bytes());
            put(&mut h, c.args.as_bytes());
            put(&mut h, c.params.as_bytes());
        }
        let full = h.finalize();
        HEXLOWER.encode(
            full.iter()
                .take(DIGEST_CHARS / 2)
                .copied()
                .collect::<Vec<u8>>()
                .as_slice(),
        )
    }
}

/// Whether `text` is a digest as [`ShownRole::digest`] writes it
pub fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_CHARS
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The targets of a role, with their ids
pub async fn role_targets(
    db: &impl ConnectionTrait,
    role: &Role::Model,
) -> Result<Vec<(TargetId, String)>, sea_orm::DbErr> {
    let ids: Vec<TargetId> = TargetRoleAssignment::Entity::find()
        .filter(TargetRoleAssignment::Column::RoleId.eq(role.id))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.target_id)
        .collect();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let mut targets: Vec<(TargetId, String)> = Target::Entity::find()
        .filter(Target::Column::Id.is_in(ids))
        .all(db)
        .await?
        .into_iter()
        .map(|t| (t.id, t.name))
        .collect();
    targets.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(targets)
}

/// What a post shows about `role` to approve a request of `requester`,
/// read from `db` now
pub async fn load(
    db: &impl ConnectionTrait,
    role: &Role::Model,
    requester: UserId,
) -> Result<ShownRole, sea_orm::DbErr> {
    let with_ids = role_targets(db, role).await?;
    let reachable_ids = reachable_targets(db, requester, Some(role.id)).await?;
    let reachable = with_ids
        .iter()
        .filter(|(id, _)| reachable_ids.contains(id))
        .map(|(_, name)| name.clone())
        .collect();
    let targets = with_ids.into_iter().map(|(_, name)| name).collect();
    let command_ids: Vec<uuid::Uuid> = RoleCommand::Entity::find()
        .filter(RoleCommand::Column::RoleId.eq(role.id))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.command_id)
        .collect();
    let commands = if command_ids.is_empty() {
        vec![]
    } else {
        RegisteredCommand::Entity::find()
            .filter(RegisteredCommand::Column::Id.is_in(command_ids))
            .all(db)
            .await?
            .into_iter()
            .map(|c| ShownCommand {
                name: c.name,
                program: c.program,
                args: c.args,
                params: c.params,
            })
            .collect()
    };
    Ok(ShownRole::new(role, targets, reachable, commands))
}

/// The targets the user can reach today through their active roles other
/// than `except` (the requested role: once a request is approved the
/// requester holds it, and its targets still count as new)
pub async fn reachable_targets(
    db: &impl ConnectionTrait,
    user_id: UserId,
    except: Option<RoleId>,
) -> Result<HashSet<TargetId>, sea_orm::DbErr> {
    let roles: Vec<_> = UserRoleAssignment::Entity::find_active()
        .filter(UserRoleAssignment::Column::UserId.eq(user_id))
        .all(db)
        .await?
        .into_iter()
        .map(|a| a.role_id)
        .filter(|id| Some(*id) != except)
        .collect();
    if roles.is_empty() {
        return Ok(HashSet::new());
    }
    Ok(TargetRoleAssignment::Entity::find()
        .filter(TargetRoleAssignment::Column::RoleId.is_in(roles))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.target_id)
        .collect())
}

/// How many target names a post shows of each kind; the rest are counted
pub const POST_TARGETS: usize = 5;

/// One entry of the command list in the reply under a post
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplyItem {
    /// A command: its name, the line it runs, and its parameters
    Command {
        name: String,
        line: String,
        params: Vec<String>,
    },
    /// A command whose definition does not parse: it runs nothing
    Broken { name: String },
}

/// The command list of the reply: empty when the role allows any command
/// (the reply says so instead) or has no commands
pub fn reply_items(shown: &ShownRole) -> Vec<ReplyItem> {
    shown
        .commands
        .iter()
        .map(|c| match c.line() {
            Some((line, params)) => ReplyItem::Command {
                name: c.name.clone(),
                line,
                params,
            },
            None => ReplyItem::Broken {
                name: c.name.clone(),
            },
        })
        .collect()
}

/// Packs rendered blocks of text into parts of at most `limit` characters,
/// in order, a newline between blocks. A block longer than `limit` is cut
/// with an ellipsis. Never returns an empty part.
pub fn pack(blocks: &[String], limit: usize) -> Vec<String> {
    let limit = limit.max(2);
    let mut parts: Vec<String> = vec![];
    let mut current = String::new();
    let mut current_len = 0;
    for block in blocks {
        let mut block = block.clone();
        let mut len = block.chars().count();
        if len > limit {
            block = block.chars().take(limit - 1).collect::<String>() + "…";
            len = limit;
        }
        let needed = if current.is_empty() { len } else { len + 1 };
        if current_len + needed > limit && !current.is_empty() {
            parts.push(std::mem::take(&mut current));
            current_len = 0;
        }
        if !current.is_empty() {
            current.push('\n');
            current_len += 1;
        }
        current.push_str(&block);
        current_len += len;
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(any_command: bool) -> Role::Model {
        Role::Model {
            id: RoleId(uuid::Uuid::nil()),
            name: "ops".into(),
            description: "operators".into(),
            is_default: false,
            provider: None,
            any_command,
            secrets_unmasked: false,
            marked_heavy: false,
        }
    }

    fn command(name: &str, args: &str) -> ShownCommand {
        ShownCommand {
            name: name.into(),
            program: "/usr/bin/systemctl".into(),
            args: args.into(),
            params: "unit = unit".into(),
        }
    }

    fn shown() -> ShownRole {
        ShownRole::new(
            &role(false),
            vec!["web".into(), "db".into()],
            vec!["db".into()],
            vec![command("status", "status -- {unit}")],
        )
    }

    #[test]
    fn the_digest_is_canonical() {
        let a = shown();
        // Order of targets and commands does not matter
        let b = ShownRole::new(
            &role(false),
            vec!["db".into(), "web".into(), "db".into()],
            vec!["db".into(), "db".into()],
            vec![command("status", "status -- {unit}")],
        );
        assert_eq!(a.digest(), b.digest());
        assert!(is_digest(&a.digest()));
        assert_eq!(a.digest().len(), DIGEST_CHARS);
        let two = |x: &str, y: &str| {
            ShownRole::new(
                &role(false),
                vec![],
                vec![],
                vec![command(x, "a"), command(y, "b")],
            )
        };
        assert_eq!(two("x", "y").digest(), two("x", "y").digest());
    }

    #[test]
    fn every_shown_part_changes_the_digest() {
        let base = shown().digest();
        let mut changed = vec![];
        let mut s = shown();
        s.targets.push("cache".into());
        changed.push(s);
        let mut s = shown();
        s.targets.pop();
        changed.push(s);
        let mut s = shown();
        s.commands[0].args = "restart -- {unit}".into();
        changed.push(s);
        let mut s = shown();
        s.commands[0].params = "unit = service".into();
        changed.push(s);
        let mut s = shown();
        s.commands.push(command("restart", "restart -- {unit}"));
        changed.push(s);
        let mut s = shown();
        s.commands.clear();
        changed.push(s);
        let mut s = shown();
        s.any_command = true;
        changed.push(s);
        let mut s = shown();
        s.secrets_unmasked = true;
        changed.push(s);
        let mut s = shown();
        s.heavy = true;
        changed.push(s);
        let mut s = shown();
        s.description = "other".into();
        changed.push(s);
        let mut s = shown();
        s.name = "ops2".into();
        changed.push(s);
        // The same targets, but one more or one less already reachable
        let mut s = shown();
        s.reachable.clear();
        changed.push(s);
        let mut s = shown();
        s.reachable = vec!["db".into(), "web".into()];
        changed.push(s);
        let digests: HashSet<String> = changed.iter().map(ShownRole::digest).collect();
        assert_eq!(digests.len(), changed.len());
        assert!(!digests.contains(&base));
    }

    #[test]
    fn boundaries_between_fields_do_not_collide() {
        let a = ShownRole::new(&role(false), vec!["ab".into(), "c".into()], vec![], vec![]);
        let b = ShownRole::new(&role(false), vec!["a".into(), "bc".into()], vec![], vec![]);
        assert_ne!(a.digest(), b.digest());
    }

    #[test]
    fn commands_are_not_shown_for_any_command() {
        let a = ShownRole::new(&role(true), vec![], vec![], vec![command("status", "x")]);
        let b = ShownRole::new(&role(true), vec![], vec![], vec![]);
        assert!(a.commands.is_empty());
        assert_eq!(a.digest(), b.digest());
    }

    #[test]
    fn packing() {
        let blocks: Vec<String> = ["aaaa", "bbbb", "cc", "dddddddddd"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(pack(&blocks, 9), ["aaaa\nbbbb", "cc", "dddddddd…"]);
        for part in pack(&blocks, 9) {
            assert!(part.chars().count() <= 9);
        }
        assert_eq!(pack(&[], 10), Vec::<String>::new());
        assert_eq!(pack(&blocks, 100), ["aaaa\nbbbb\ncc\ndddddddddd"]);
    }

    #[test]
    fn targets_split_by_reach() {
        let s = ShownRole::new(
            &role(false),
            vec!["beta".into(), "alpha".into()],
            // Only the role's own targets count
            vec!["beta".into(), "gamma".into()],
            vec![],
        );
        assert_eq!(s.reachable, ["beta"]);
        assert_eq!(s.new_targets(), ["alpha"]);
    }

    #[test]
    fn command_lines() {
        let c = ShownCommand {
            name: "unit-status".into(),
            program: "/usr/bin/systemctl".into(),
            args: "status --no-pager --lines={lines} -- {unit}".into(),
            params: "unit = unit\nlines = integer 0-500".into(),
        };
        let (line, params) = c.line().unwrap();
        assert_eq!(
            line,
            "/usr/bin/systemctl status --no-pager --lines={lines} -- {unit}"
        );
        assert_eq!(params, ["unit = unit", "lines = integer 0-500"]);
        let broken = ShownCommand {
            program: "relative".into(),
            ..c
        };
        assert_eq!(broken.line(), None);
    }
}
