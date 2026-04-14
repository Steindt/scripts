import os
from subprocess import call

"""
Create a repository and upload to github for multiple folders, uses https://cli.github.com/
Structure:
  .\root\sub_dir\repo
"""
os.chdir("D:\Thesis\Extracted")
wd = os.getcwd()
sub_dirs = next(os.walk("."))[1]
folders = dict()
for sub_dir in sub_dirs:
  repo = next(os.walk(sub_dir))[1][0]
  os.chdir(f"{sub_dir}/{repo}")
  call(["git", "init"])
  call(["git", "add", "."])
  call(["git", "commit", "-m", "Initial commit"])
  call(["gh", "repo", "create", repo, "--private", "--push", "--source", os.getcwd()])
  os.chdir(wd)
print("Done")