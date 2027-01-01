use super::*;
use chain_engine::record::Code;
use mcp::Frame;
use std::{
    collections::HashMap,
    io::BufRead,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
};

struct FrameState {
    received: Instant,
    id: Option<String>,
    data: Vec<u8>,
    cancelled: Arc<AtomicBool>,
    tool: bool,
}
#[derive(Default)]
struct InputState {
    ids: Mutex<HashMap<String, (bool, Arc<AtomicBool>)>>,
    disconnected: AtomicBool,
}

impl InputState {
    fn collect(&self, send: mpsc::SyncSender<FrameState>) -> io::Result<()> {
        let mut input = io::stdin().lock();
        let start = Instant::now();
        let (mut budget, mut last) = (mcp::FRAME_BUDGET, 0.);
        loop {
            let mut bytes = Vec::new();
            if (&mut input)
                .take(mcp::MAXIMUM_REQUEST_BYTES as u64 + 2)
                .read_until(b'\n', &mut bytes)?
                == 0
            {
                return Ok(());
            }
            if bytes.pop() != Some(b'\n') || bytes.len() > mcp::MAXIMUM_REQUEST_BYTES {
                return Err(denied());
            }
            (budget, last) = mcp::refill(
                budget,
                last,
                start.elapsed().as_secs_f64(),
                mcp::FRAME_REFILL_PER_SECOND,
                mcp::FRAME_BUDGET,
            );
            if budget < 1. {
                return Err(denied());
            }
            budget -= 1.;
            match mcp::classify(&bytes) {
                Frame::Cancel(id) => {
                    if let Some((true, cancelled)) =
                        self.ids.lock().map_err(|_| denied())?.get(&id.encode())
                    {
                        cancelled.store(true, Ordering::Release);
                    }
                }
                Frame::Ignored => (),
                Frame::Request { id, method } => {
                    let cancelled = Arc::new(AtomicBool::new(false));
                    let tool = method.as_deref() == Some("tools/call");
                    let id = id.map(|id| id.encode());
                    if let Some(id) = &id {
                        if self
                            .ids
                            .lock()
                            .map_err(|_| denied())?
                            .insert(id.clone(), (tool, cancelled.clone()))
                            .is_some()
                        {
                            return Err(denied());
                        }
                    }
                    send.try_send(FrameState {
                        received: Instant::now(),
                        id,
                        data: bytes,
                        cancelled,
                        tool,
                    })
                    .map_err(|_| denied())?;
                }
            }
        }
    }
}

pub(crate) fn serve_stdio(vault: Uuid, agent: &str, no_prompt: bool) -> io::Result<()> {
    serve(agent, Some(vault), no_prompt, None)
}

type Sign<'a> =
    dyn FnMut(&str, Instant, &mut dyn FnMut() -> io::Result<()>) -> Result<String, Code> + 'a;

#[cfg(windows)]
pub(crate) fn serve_git(agent: &str, sign: &mut Sign<'_>) -> io::Result<()> {
    serve(agent, None, false, Some(sign))
}

fn serve(
    agent: &str,
    vault: Option<Uuid>,
    no_prompt: bool,
    mut sign: Option<&mut Sign<'_>>,
) -> io::Result<()> {
    let mut state = if sign.is_some() {
        mcp::State::git_only(agent, 0.)
    } else {
        mcp::State::new(agent, 0.)
    }
    .map_err(|_| denied())?;
    let mut approvals = chain_engine::authz::ApprovalLimiter::default();
    let mut used = std::collections::HashSet::new();
    let mut output = output::Output::open()?;
    let start = Instant::now();
    let input = Arc::new(InputState::default());
    let reader = input.clone();
    let (send, frames) = mpsc::sync_channel(16);
    thread::spawn(move || {
        let _ = reader.collect(send);
        reader.disconnected.store(true, Ordering::Release);
    });
    for mut frame in frames {
        let mut alive = || {
            if frame.tool
                && (frame.cancelled.load(Ordering::Acquire)
                    || input.disconnected.load(Ordering::Acquire))
            {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        };
        if alive().is_ok() {
            match mcp::handle_portable(&mut state, &frame.data) {
                Step::Silent => (),
                Step::Reply(reply) => line(&mut output, reply.as_bytes(), &mut alive, &mut false)?,
                Step::Tool {
                    id,
                    name,
                    arguments,
                } => {
                    let mut partial = false;
                    // Old windows reject this prefix as invalid JSON. Never retry interactively.
                    if no_prompt {
                        frame.data.insert(0, 0);
                    }
                    let result = match mcp::start_tool(
                        &mut state,
                        &name,
                        &arguments,
                        start.elapsed().as_secs_f64(),
                    ) {
                        Err(code) => Ok(Some(mcp::tool_call_error(&id, code, &name))),
                        Ok(mcp::Call::GitCommit { message }) => {
                            let deadline = frame.received + Duration::from_secs(60);
                            let result = (|| {
                                if used.len() >= 512 || !used.insert(id.encode()) {
                                    return Err(Code::Denied);
                                }
                                if Instant::now() >= deadline {
                                    return Err(Code::Expired);
                                }
                                approvals.reserve(start.elapsed().as_secs_f64())?;
                                let oid = sign.as_mut().ok_or(Code::Denied)?(
                                    &message, deadline, &mut alive,
                                )?;
                                if Instant::now() >= deadline {
                                    return Err(Code::Expired);
                                }
                                mcp::finish_git_commit(&id, &oid)
                            })();
                            if alive().is_err() {
                                Ok(None)
                            } else {
                                Ok(Some(result.unwrap_or_else(|code| {
                                    mcp::tool_call_error(&id, code, &name)
                                })))
                            }
                        }
                        Ok(_) => forward(
                            vault.ok_or_else(denied)?,
                            agent,
                            &frame.data,
                            &mut output,
                            &mut alive,
                            &mut partial,
                        ),
                    };
                    match result {
                        Err(e) if partial => return Err(e),
                        Err(_) if alive().is_err() => (),
                        Err(_) => line(
                            &mut output,
                            mcp::tool_error(&id, Code::Denied).as_bytes(),
                            &mut alive,
                            &mut partial,
                        )?,
                        Ok(Some(reply)) => {
                            line(&mut output, reply.as_bytes(), &mut alive, &mut partial)?
                        }
                        Ok(None) => (),
                    }
                }
            }
        }
        if let Some(id) = frame.id {
            input.ids.lock().map_err(|_| denied())?.remove(&id);
        }
    }
    Ok(())
}

fn line(
    output: &mut output::Output,
    data: &[u8],
    alive: &mut impl FnMut() -> io::Result<()>,
    partial: &mut bool,
) -> io::Result<()> {
    for mut bytes in [data, &b"\n"[..]] {
        while !bytes.is_empty() {
            let count = bytes.len().min(4096);
            let n = wait_io(|| output.write(&bytes[..count]), alive)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            *partial = true;
            bytes = &bytes[n..];
        }
    }
    Ok(())
}
fn forward(
    vault: Uuid,
    agent: &str,
    frame: &[u8],
    output: &mut output::Output,
    alive: &mut impl FnMut() -> io::Result<()>,
    partial: &mut bool,
) -> io::Result<Option<String>> {
    let mut connection = connect(vault, agent)?;
    let until = Instant::now() + Duration::from_secs(45);
    let mut active = || {
        alive()?;
        if Instant::now() >= until {
            Err(denied())
        } else {
            Ok(())
        }
    };
    send_packet(&mut connection, frame, &mut active)?;
    let mut kind = [0];
    receive(&mut connection, &mut kind, &mut active)?;
    let mut response = packet(&mut connection, &mut active)?;
    if response.contains(&b'\n')
        || response.contains(&b'\r')
        || response.len() > mcp::MAXIMUM_RESPONSE_BYTES
    {
        return Err(denied());
    }
    match kind[0] {
        b'E' => {
            return Ok(Some(
                String::from_utf8(std::mem::take(&mut response)).map_err(|_| denied())?,
            ))
        }
        b'P' => (),
        _ => return Err(denied()),
    }
    let mut validate = || {
        send(&mut connection, b"?", &mut active)?;
        let mut verdict = [0];
        receive(&mut connection, &mut verdict, &mut active)?;
        if verdict != *b"Y" {
            return Err(denied());
        }
        active()
    };
    line(output, &response, &mut validate, partial)?;
    let _ = send(&mut connection, b".", &mut active);
    Ok(None)
}
