import os
from subprocess import Popen, call
import subprocess

"""
Downloads all repositories owned by the account
"""
os.chdir("D:\Thesis\Extracted")
repos = Popen(["gh", "repo", "list", "--limit", "100"], stdout=subprocess.PIPE).stdout.read().decode("utf-8").split("\n")
repo_names = []
for i in repos:
  if i == "": 
    continue
  repo_names.append(i.split("\t")[0].split("/")[1])

existing = next(os.walk("."))[1]
count = 0
for i in repo_names:
  if i not in existing and not i.endswith("-"):
    count += 1
    call(["gh", "repo", "clone", i])

print(count)