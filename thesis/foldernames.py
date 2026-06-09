import os

"""
Change multiple subdirectories names to their parents name
From:
  .\sub_dir\sub_sub_dir
To:
  .\sub_dir\sub_dir
"""
os.chdir("D:\Thesis\Extracted")
sub_dirs = next(os.walk("."))[1]
for sub_dir in sub_dirs:
  sub_sub_dir = next(os.walk(sub_dir))[1][0]
  if sub_dir == sub_sub_dir:
    continue
  os.rename(f"{sub_dir}/{sub_sub_dir}", f"{sub_dir}/{sub_dir}")
  print(f"Changed from {sub_dir}/{sub_sub_dir} to {sub_dir}/{sub_dir}")
