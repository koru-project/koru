# Security policy

koru stands in front of other people's applications. A way round its
inspection, or a way to make it fall over, matters to everyone who runs
it, so please tell us before you tell the world.

## Reporting a vulnerability

Use GitHub's private reporting: on the repository's **Security** tab,
choose **Report a vulnerability**. The report is visible only to the
maintainers. Please do not open a public issue, pull request or
discussion for it.

Say what you can of:

- the version or commit, and the part of the configuration that matters
  (leave out secrets, host names and addresses);
- the request, or the steps, that show the problem: a `curl` command is
  ideal;
- what you expected and what happened;
- what you think it lets an attacker do.

We aim to answer within 3 working days, and to say within 10 whether we
agree it is a vulnerability and what we plan to do. We will keep you
informed until a fix is released, and credit you in the release notes
unless you would rather not be named.

## What counts

Vulnerabilities, reported privately:

- koru forwards a request that is read differently by koru and by the
  application behind it (request smuggling, path or encoding confusion),
  so that access rules, routes or exclusions are bypassed;
- a request or a connection makes koru crash, hang, or use memory or CPU
  without bound;
- the admin interface: signing in without credentials, acting as another
  user, reading or changing configuration without the right to;
- secrets (private keys, tokens, passwords, masked headers) reaching logs,
  events, metrics or answers;
- forging what koru signs: challenge passes, session cookies, bait keys,
  maze addresses;
- certificates issued, or client certificates accepted, for names or
  people they should not be.

Not vulnerabilities, and welcome as ordinary public issues:

- **An attack payload the detectors miss.** No firewall catches
  everything; a missed payload is a detection gap, and the report helps
  everyone. Open an issue with the request. (If the miss comes from koru
  and the application reading the same request differently, that is the
  first item above: report it privately.)
- A harmless request that is blocked (a false positive).
- Problems that need a configuration the documentation warns against.

## Supported versions

koru is pre-release. Fixes go to the `main` branch and into the next
release; there are no maintained older versions yet.
