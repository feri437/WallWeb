#!/usr/bin/env python3
"""Deploy WallCore Worker via stored custom.cloudflare-farham437 surrogate.
Secret read from ~/.config/wallcore/secret, piped to wrangler, never printed."""
import os, subprocess, sys
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import dynamic_credential_entry
entry = dynamic_credential_entry("custom.cloudflare-farham437")
surrogate = str(entry["surrogate"]).strip(); assert surrogate.startswith("hsurr:")
env = dict(os.environ, CLOUDFLARE_API_TOKEN=surrogate,
           CLOUDFLARE_ACCOUNT_ID="5126a335ff857b65dadca0644f0dcf70")
here = os.path.dirname(os.path.abspath(__file__))
r = subprocess.run(["npx","-y","wrangler@4","deploy"], cwd=here, env=env, timeout=600)
if r.returncode: sys.exit(r.returncode)
secret = open(os.path.expanduser("~/.config/wallcore/secret"),"rb").read().strip()
r = subprocess.run(["npx","-y","wrangler@4","secret","put","WALLCORE_SECRET"],
                   cwd=here, env=env, input=secret, timeout=300)
sys.exit(r.returncode)
