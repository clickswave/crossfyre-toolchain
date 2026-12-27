# Security Policy

## Reporting a vulnerability

If you find a security issue in any of the Crossfyre toolchain tools, please report it privately. Do **not** open a public GitHub issue, and do not disclose it publicly until we have had a chance to fix it.

Email **team@clickswave.org** with:

- The tool and version affected.
- A description of the issue and its impact.
- Steps to reproduce, or a proof of concept if you have one.

We will acknowledge your report, keep you updated on the fix, and credit you once a patch is released (unless you prefer to remain anonymous).

## Scope

This policy covers the code in this repository: the recon and scanning engines (`ambulo`, `voyage`, `doorward`, `toolmark`, `plessor`), the out-of-band server (`oast`), the node agent (`node`), and the `crossfyre` CLI. For issues in the hosted Crossfyre platform, use the same address and say so in your report.

One deployment note, so reports land on the right thing. Each engine daemon speaks JSON over TCP, binds loopback by default, and takes only requests that carry its token: the one it keeps in `daemon.token` in the toolchain directory, readable by the account that runs it, or the one `CFX_DAEMON_TOKEN` sets. `CFX_DAEMON_BIND` moves the listener; the token then crosses the network in the clear, so a daemon deliberately bound to a public interface is a configuration choice and not a finding on its own. A way to reach a loopback-bound daemon from off-host is, and so is a way for another account to have a daemon do anything without the token, or to read the token. With `CFX_DAEMON_TOKEN` set, which is for daemons on another host or under another account, the engines' own commands and `crossfyre mcp` do not check who listens on an engine's port before they send it the token and the request, so an account that takes the port of a stopped daemon can read both.

## A note on responsible use

These are offensive-security tools. Running them against systems you do not own or have explicit written authorization to test may be illegal. Reports that amount to "this tool can scan things" are not vulnerabilities. We are interested in flaws in the tools themselves: memory safety, credential handling, unexpected outbound connections, and similar.
