from subprocess import call, Popen
import subprocess
import signal
import glob
import os
import time
import socket

"""
Runs SAST and DAST for projects
"""

env = os.environ.copy()
env["AI_INTEGRATIONS_OPENAI_BASE_URL"]="mock"
env["AI_INTEGRATIONS_OPENAI_API_KEY"]="mock"
env["DATABASE_URL"]="postgresql://postgres:postgres@localhost:5432/app"
env["BASE_PATH"]="/"
env["SESSION_SECRET"]="mock"
env["NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY"]="mock"
env["CLERK_PUBLISHABLE_KEY"]="mock"
env["CLERK_SECRET_KEY"]="mock"

base_port = 8080

def check_server(hostname, port):
  while True:
    try:
      print("Connecting to localhost", port)
      with socket.create_connection((hostname, port)):
        print("Successful connection")
        break
    except:
      time.sleep(5)


for path in glob.glob("/mnt/d/Thesis/Extracted/*"):
  r = path.split("/")[5]
  ports_to_scan = []
  print(f"Project: {path}")
  proc = []
  if os.path.isfile(f"/mnt/d/Thesis/Reports/nikto/{r}.json"):
    print(f"Already exists report for {r}")
    continue

  if r[0].isupper():
    p = path + "/" + r
    os.chdir(p)
    call(["pnpm", "i", "--dangerously-allow-all-builds"])
    port = base_port
    for p2 in glob.glob(f"{p}/artifacts/*"):
      artifact = p2.split("/")[-1] # Get workspace name
      if artifact == "mockup-sandbox": # Replit preview stuff
        continue
      ports_to_scan.append(str(port))
      env["PORT"]=str(port)
      pa = Popen(["pnpm", "--filter", artifact, "dev"], stdout=subprocess.PIPE, env=env, preexec_fn=os.setpgrp)
      check_server("localhost", str(port))
      proc.append(pa) # Run workspaces on different ports
      print(f"Workspace: {artifact}")
      port += 1
  else:
    p = path
    os.chdir(p)
    ports_to_scan.append(str(base_port))
    env["PORT"]=str(base_port)
    if not os.path.isdir("node_modules"): # Don't have to do it if already exists
      call(["npm", "i"])
    else:
      print("node_modules exists")
    pa = Popen(["npm run dev"], env=env, shell=True, preexec_fn=os.setpgrp)
    check_server("localhost", str(base_port))
    proc.append(pa)

  call(["/mnt/d/Thesis/scripts/nikto/program/nikto.pl", "-h", "localhost", "-p", ",".join(ports_to_scan), "-F", "json", "-o", f"/mnt/d/Thesis/Reports/nikto/{r}.json"]) # DAST
  call(["/mnt/d/Thesis/scripts/bin/bearer", "scan", "--format", "json", p, "--scanner=sast", "--output", f"/mnt/d/Thesis/Reports/bearer/{r}.json"]) # SAST
  
  c = len(proc)
  c2 = len(proc)
  for p in proc:
    os.killpg(os.getpgid(p.pid), signal.SIGTERM)
    c2 -= 1
  print(f"Killed {c-c2} processes")
  proc.clear()

print("Completed")