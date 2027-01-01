//! Git owns the commit transaction and runs hooks. Its signer helper can
//! relay one exact commit to the interactive owner and has no vault session.
use super::*;
use chain_vault::{
    access::{Access, AgentAccess, SavedSigner},
    gnupg::Signature,
};
mod agent;
mod bridge;
pub(crate) use agent::git_agent;
mod payload;
mod repository;
use payload::Snapshot;
use repository::Repository;

fn failed() -> io::Error {
    io::Error::other("Could not confirm the signed commit. Check the staged changes, Git history, signing link and Gpg4win before retrying.")
}

pub(crate) fn git_helper(args: &[OsString]) -> io::Result<()> {
    bridge::relay(args).map_err(|_| io::Error::other("Git signing request denied."))
}

pub(crate) fn commit(args: &[OsString]) -> io::Result<()> {
    perform(args).map_err(|_| failed())
}

fn perform(args: &[OsString]) -> io::Result<()> {
    let args = words(args)?;
    let parts = args.iter().map(String::as_str).collect::<Vec<_>>();
    let ["--key", name, "-m", message, "--file", raw] = parts.as_slice() else {
        return Err(failed());
    };
    if !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
        || !local(raw)
        || !payload::visible(raw)
        || !payload::subject(message)
    {
        return Err(failed());
    }
    let repo = Repository::open(std::env::current_dir()?)?;
    let console = Console::open()?;
    console.show(&format!("\r\nChain: review staged changes in {}\r\nVault: {raw}\r\nPress Esc to cancel. Input is hidden.\r\n",repo.root.display()))?;
    let (access, session) = owner(&console, path(raw)?)?;
    let signer = access
        .signers(&session)?
        .into_iter()
        .find(|s| s.link.name == *name)
        .ok_or_else(failed)?;
    let current = || Instant::now() < console.deadline;
    let request = Commit {
        repo: &repo,
        message,
        access: &access,
        session: &session,
        signer: &signer,
        agent: None,
    };
    let id = request.run(&current, |review| {
        console.show(review)?;
        confirm(&console)
    })?;
    output(json!({"commit":id}))
}

struct Commit<'a> {
    repo: &'a Repository,
    message: &'a str,
    access: &'a Access,
    session: &'a kdbx::Session,
    signer: &'a SavedSigner,
    agent: Option<(&'a str, AgentAccess)>,
}

impl Commit<'_> {
    fn check_link(&self, current: &impl Fn() -> bool) -> io::Result<()> {
        if !current() {
            return Err(failed());
        }
        self.access.require_signer(self.session, self.signer)
    }

    fn run(
        &self,
        current: &impl Fn() -> bool,
        approve: impl Fn(&str) -> io::Result<()>,
    ) -> io::Result<String> {
        let root = self.repo.root.display();
        let link = &self.signer.link;
        let message = self.message;
        if !current() || !payload::subject(message) {
            return Err(failed());
        }
        let approve = |text: &str| {
            self.access
                .approve_signer(self.session, self.signer, self.agent, || {
                    if !current() {
                        return Err(failed());
                    }
                    approve(text)
                })
        };
        approve(&format!("Run Git and local hooks in this trusted repository?\r\nRepository: {root}\r\nSubject: {message}\r\nSigner: {} ({})\r\nHooks can make changes even if you decline the signature. Signing requires a separate review.\r\n", link.name,link.fingerprint))?;
        self.check_link(current)?;
        let original = self.repo.snapshot(current)?;
        let (bytes, signature) = bridge::sign(
            self.repo,
            message,
            &link.fingerprint,
            current,
            |bytes, live| {
                let author = original.check(bytes, message).ok_or_else(failed)?;
                let active = || current() && live();
                let recheck = || {
                    if self.repo.snapshot(&active)? != original {
                        return Err(failed());
                    }
                    self.check_link(&active)
                };
                recheck()?;
                let review = self.access.review_signature(
                    self.session,
                    self.signer.id,
                    &self.signer.revision,
                    bytes,
                    active,
                )?;
                if review.link() != link || !active() {
                    return Err(failed());
                }
                approve(&format!("Sign this exact Git commit?\r\nRepository: {root}\r\nBranch: {}\r\nSubject: {message}\r\nAuthor and committer: {author}\r\nParent: {}\r\nTree: {}\r\nSHA-256: {}\r\nHome: {}\r\nPrimary: {}\r\nSigning fingerprint: {}\r\nGnuPG may ask for your passphrase or token.\r\n",
                original.branch,original.parent.as_deref().unwrap_or("initial commit"),original.tree,review.digest(),link.source.home.display(),link.primary,link.fingerprint))?;
                recheck()?;
                let signature = self
                    .access
                    .sign_reviewed(self.session, review, bytes, active)?;
                recheck()?;
                Ok(signature)
            },
        )?;
        let id = self
            .repo
            .verify(&original, message, &bytes, &signature.armor, current)?;
        self.check_link(current)?;
        Ok(id)
    }
}
