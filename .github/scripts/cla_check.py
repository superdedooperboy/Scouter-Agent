#!/usr/bin/env python3
"""CLA check for pull requests — read-only, no third-party code.

A contributor signs the CLA (CLA.md) by adding ONE line to CLA-SIGNATURES.txt in their first pull
request. This check passes when the PR's author has already signed (their line is on the base branch)
or the PR adds a valid line for them. It fails when the PR adds a line for anyone else, or edits or
removes an existing signature.

It runs on the `pull_request` event with a read-only token, so an outsider's PR can't gain write access
through it. Because a PR can also edit this script or its workflow, it is a record and a reminder, not a
security boundary: review any PR that touches .github/ or CLA-SIGNATURES.txt as you would code.

In CI: PR_AUTHOR is the PR author's login; the checkout is the PR's merge commit with its first parent
(the base branch) fetched. Pure standard library.
"""
import os
import re
import subprocess
import sys

SIGNATURES = "CLA-SIGNATURES.txt"
PHRASE = "I have read the CLA Document and I hereby sign the CLA"
EXEMPT = {"superdedooperboy", "dependabot[bot]", "github-actions[bot]"}
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _content_lines(text):
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]


def parse_line(line):
    """Return (login, name, date) for a well-formed signature line, else raise ValueError(reason)."""
    parts = [p.strip() for p in line.split("|")]
    if len(parts) != 4:
        raise ValueError("expected 4 fields separated by '|': login | full name | YYYY-MM-DD | the sentence")
    login, name, date, phrase = parts
    login = login.lstrip("@")
    if not LOGIN_RE.match(login):
        raise ValueError("'%s' is not a GitHub username" % login)
    if not name:
        raise ValueError("the full name is empty")
    if not DATE_RE.match(date):
        raise ValueError("the date must be YYYY-MM-DD")
    if phrase != PHRASE:
        raise ValueError("the last field must be exactly: %s" % PHRASE)
    return login, name, date


def signed_logins(text):
    """Logins (lower-cased) with a well-formed line in `text`; malformed lines are ignored here."""
    out = set()
    for ln in _content_lines(text):
        try:
            out.add(parse_line(ln)[0].lower())
        except ValueError:
            continue
    return out


def check(author, base_text, head_text):
    """Return (ok, message). Pure: no I/O."""
    who = (author or "").strip()
    if not who:
        return False, "Couldn't tell who opened this pull request."
    if who.lower() in EXEMPT:
        return True, "%s is exempt from the CLA (maintainer or bot)." % who
    base, head = _content_lines(base_text), _content_lines(head_text)
    remaining = list(head)
    for ln in base:                                     # every existing signature must survive unchanged
        if ln in remaining:
            remaining.remove(ln)
        else:
            return False, ("This pull request changes or removes an existing line in %s. Signatures can "
                           "only be added, never edited or removed." % SIGNATURES)
    for ln in remaining:                                # what this PR adds: only the author's own line
        try:
            login, _name, _date = parse_line(ln)
        except ValueError as e:
            return False, "The line added to %s isn't valid: %s.\n\n    %s" % (SIGNATURES, e, ln)
        if login.lower() != who.lower():
            return False, ("%s adds a signature for '%s', but this pull request is from '%s'. You can only "
                           "sign for yourself." % (SIGNATURES, login, who))
    if who.lower() in signed_logins("\n".join(base)):
        return True, "%s has signed the CLA." % who
    if who.lower() in signed_logins("\n".join(remaining)):
        return True, "%s signs the CLA in this pull request. Thank you!" % who
    return False, instructions(who)


def instructions(who):
    return ("**%s hasn't signed the Contributor License Agreement yet.**\n\n"
            "Please read [CLA.md](https://github.com/superdedooperboy/Scouter-Agent/blob/main/CLA.md), then add this line to the end of `%s` in this pull "
            "request, with your full name and today's date:\n\n"
            "```\n%s | Your Full Name | YYYY-MM-DD | %s\n```\n\n"
            "It's a one-time step: once it's merged, your later pull requests pass automatically. "
            "Contributing on behalf of an employer? Please say so on the pull request first."
            % (who, SIGNATURES, who, PHRASE))


def _git_show(ref_path):
    r = subprocess.run(["git", "show", ref_path], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def main():
    author = os.environ.get("PR_AUTHOR", "")
    base_text = _git_show("HEAD^1:" + SIGNATURES)       # the base branch side of the PR's merge commit
    try:
        with open(SIGNATURES, encoding="utf-8") as f:
            head_text = f.read()
    except OSError:
        head_text = ""
    ok, msg = check(author, base_text, head_text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("## Contributor License Agreement\n\n%s\n" % msg)
    print(msg)
    if not ok:
        print("::error title=CLA not signed::%s" % msg.splitlines()[0].replace("*", ""))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
