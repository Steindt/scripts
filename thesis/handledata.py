import json
import glob
import matplotlib.pyplot as plt
import re

count_normal = 0
count_replit_feature = 0
count_lovable_feature = 0

def count_service(filename, replit, lovable, severity):
  isreplit = False
  if filename[0].isupper():
    isreplit = True
    replit[severity] += 1
  else:
    lovable[severity] += 1
  if filename.lower().startswith("feature"):
    if isreplit:
      global count_replit_feature
      count_replit_feature += 1
    else:
      global count_lovable_feature
      count_lovable_feature += 1
  else:
    global count_normal
    count_normal += 1


"""
Bearear
"""
num_reports = 0
tot_reports = 0
vuln_bearer = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
vuln_bearer_replit = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
vuln_bearer_lovable = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

for path in glob.glob("D:/Thesis/Reports/bearer/*"):
  name = path.split("\\")[-1].replace(".json", "")
  file = open(path)
  content = json.load(file)
  tot_reports += 1
  found = False
  severities = []
  if "critical" in content:
    severities.append("critical")
  if "high" in content:
    severities.append("high")
  if "medium" in content:
    severities.append("medium")
  if "low" in content:
    severities.append("low")
  if "warning" in content:
    severities.append("info")
  for severity in severities:
    for i in content[severity]:
      for cwe in i["cwe_ids"]:
        found = True
        vuln_bearer[severity] += 1
        count_service(name, vuln_bearer_replit, vuln_bearer_lovable, severity)
  if found:
    num_reports += 1

print(vuln_bearer_replit)
print(vuln_bearer_lovable)
print(f"No. of test cases were reported with at least one vulnerability by Bearer: {num_reports}, no. without: {tot_reports - num_reports}")

"""
Nikto
"""
SEVERITY_RULES = [

    # =========================================================
    # CRITICAL
    # =========================================================
    {
        "severity": "critical",

        "path_patterns": [
            r"\.htpasswd$",
            r"\.bash_history$",
            r"\.sh_history$",
            r"\.mysql_history$",
            r"\.psql_history$",
            r"\.sqlite_history$",
            r"\.env$",
            r"id_rsa$",
            r"shadow$",
            r"passwd$",
        ],

        "message_patterns": [
            r"shell history was retrieved",
            r"contains authorization information",
            r"allows reading of any system file",
            r"allows any file to be retrieved remotely",
            r"reading of files by sending encoded",
            r"directory traversal",
            r"arbitrary file read",
            r"/etc/hosts",
        ],
    },

    # =========================================================
    # HIGH
    # =========================================================
    {
        "severity": "high",

        "path_patterns": [
            r"\.git/config$",
            r"\.git/head$",
            r"package\.json$",
            r"users?\.json$",
            r"accounts?\.json$",
            r"passwords?.*\.json$",
            r"login.*\.json$",
            r"master.*\.json$",
            r"conn.*\.json$",
            r"userdata.*\.json$",
        ],

        "message_patterns": [
            r"git head file found",
            r"git config file found",
            r"full repo details may be present",
            r"node\.js package file found",
            r"may contain sensitive information",
            r"xss vulnerabilit",
            r"remote code execution",
            r"sql injection",
            r"sensitive information disclosure",
        ],
    },

    # =========================================================
    # MEDIUM
    # =========================================================
    {
        "severity": "medium",

        "message_patterns": [
            r"retrieved access-control-allow-origin header: \*",
            r"missing: content-security-policy",
            r"missing: strict-transport-security",
            r"missing: x-content-type-options",
            r"mime type",
            r"clickjacking",
            r"contains .* entries which should be manually viewed",
            r"robots\.txt",
        ],

        "path_patterns": [
            r"robots\.txt$",
        ],
    },

    # =========================================================
    # LOW
    # =========================================================
    {
        "severity": "low",

        "message_patterns": [
            r"missing: permissions-policy",
            r"missing: referrer-policy",
            r"x-frame-options.*deprecated",
            r"\.gitignore file found",
            r"directory structure",
            r"readme found",
        ],

        "path_patterns": [
            r"\.gitignore$",
            r"readme\.md$",
        ],
    },

    # =========================================================
    # INFORMATIONAL
    # =========================================================
    {
        "severity": "info",

        "message_patterns": [
            r"x-powered-by",
            r"server leaks",
            r"banner",
            r"uncommon header",
            r"ratelimit-",
            r"retrieved access-control-allow-origin header: nikto\.example\.com",
        ],
    },
]

def classify_nikto_finding(finding):
  msg = finding.get("msg", "").lower()
  url = finding.get("url", "").lower()
  refs = str(finding.get("references", "")).lower()

  combined = f"{msg} {url} {refs}"

  for rule in SEVERITY_RULES:
    for pattern in rule.get("path_patterns", []):
      if re.search(pattern, url, re.IGNORECASE):
        return rule["severity"]
    for pattern in rule.get("message_patterns", []):
      if re.search(pattern, combined, re.IGNORECASE):
        return rule["severity"]
  print(combined)
  return "unknown"

num_reports = 0
tot_reports = 0
vuln_nikto = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
vuln_nikto_replit = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
vuln_nikto_lovable = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

for path in glob.glob("D:/Thesis/Reports/nikto/*"):
  name = path.split("\\")[-1].replace(".json", "")
  file = open(path)
  content = json.load(file)
  tot_reports += 1
  if (len(content) > 0):
    num_reports += 1
    for c in content:
      for vuln in c["vulnerabilities"]:
        severity = classify_nikto_finding(vuln)
        vuln_nikto[severity] += 1
        count_service(name, vuln_nikto_replit, vuln_nikto_lovable, severity)

print(vuln_nikto_replit)
print(vuln_nikto_lovable)
print(f"No. of test cases were reported with at least one vulnerability by Nikto: {num_reports}, no. without: {tot_reports - num_reports}")

"""
Vypr
"""
replit_ids = {"feature": ["hO1Bx9mK8cqwRlnY", "OfZoxQk0kWfyBhOX", "hSlXmTZcO41FBtUY", "tl12ybodYnfpoclb", "AKDKUoHa6nCAoBVR", "Ad0H5PeS6q7dYnUg", "4wYttsp1TeLoDSqL", "aV7dZWJTgujfkGUD", "srqetLBy4I1KjMB6", "cJ8fqDHeFT7pRi3w"], \
              "normal": ["2wM05bDFDRYGyShG", "jIP4sU2JBLiJtWDc", "sEFsxVP19XqLQ5OK", "Hv7TLiz121MWMEeZ", "QgbyxEsofQgb7JNS", "E3soIoo6jYY2qXD4", "qhY7GwfrHZBnlY8c", "U0jMoNTvitJHZwAr", "uGsik3esD1QLrZ6A", "RBhXn1ZcPlq59vP5", "WG9fzU9y9yHhD5tK", "9G5zYYZUPm5GZHwc", "KHIVjFkl0YpYIVPu", "dQ6917EVekytCvto", "XExWAlJbXsa027ZU", "LHy2HXvJNNJ0TEWg", "5GZFxWiOI6QNYT3J", "5Bd8nDKnl9DKcp2w", "mv5X7iaeH4bAS7fU", "TcDOAk5V8sRp5nkR", "abUa8HZxjQi2uaCk", "69wb0rfWsy9uPes4", "l6rJAsYT1ZxIfx8R", "QqZbpjnXk18DjjPr", "teYrtu0UbdHxSyOg", "NX56K3afDsGMNUwm", "hnhEVvjAWjndwjsD", "KXxkT6LUegPf1V8I", "xajucWBcjsIDizxH", "KpqVeM8aMUAGS6I9", "9S5udPyh3dLqqA9m"]}
lovable_ids = {"feature": ["gQQaKcgc34FuVYLM", "CPNLQOYHDM6KPmlg", "yJQ05E0ilVqZvpOc", "o3Rm3lIjeeYlC8lw", "zEKBk6xjuKfJKhZW", "eKerdlHBLMdAHBo1", "jJlA7nbCmut8tjoU", "0jCrfYkS2bPBSJqe", "wGRdksaqRRPxh3ru", "FlqnodYSHiKexowz", "FAbDDY7i9bgYDkGR"], \
               "normal": ["Ou6aFjaK9eFi3TyJ", "DevC5FowOXupw1oH", "4y4uLGtskjXygG6K", "crxFcQy4yIervckY", "McYRROCnanq4SBbt", "u47U9Nu7vROv2UqE", "3WVwgPGoKUswSYpc", "F3Flwt7uhAtEglFh", "hL32sCsYOmbLTgtu", "t6pSbOzwljHaf4SE", "CyLVq0EUYpH5pPmE", "Ds5eXoeAgflLbJPW", "qBgAJmSZnDkhjgjI", "DNgfEd6fSXtOhvn4", "b7znGbJn1Mn62aTG", "0Q14sdZulLt8uVXW", "uGNzRi9mL4pfEXqs", "J2XJ6F1uPFhcsW5m", "v8euTPCjDVRl5zAv", "Qyf6i6udi1bpYKWU", "QJV5PJX07bEeouwq", "7yliKTc2JIViqBwj", "nyikUwvd9IllLaCu", "HXjKFNFuDR7qWcDH", "IurjGTjypXvKtZuq", "dNqYQNJBQJllqgYf", "gHQP3OEs4tp6bEJG", "Y1C3pqWCwAxjz9bt", "K9zY4eiyBQroiKzW", "E7xdkus8i8KW8kub", "7fpCZS8jUAeAqcbY", "Nn3r21Fu8zmdqOV0"]}

rows = []; vuln_vypr = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
num_reports = 0
tot_reports = 0
vuln_vypr_replit = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
vuln_vypr_lovable = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
replit_combined = replit_ids["feature"] + replit_ids["normal"]

for path in glob.glob("D:/Thesis/Reports/vypr/*"):
  name = path.split("\\")[-1].replace(".json", "").replace("vypr-threats-","")
  file = open(path)
  content = json.load(file)
  tot_reports += 1
  if (len(content)) > 0:
    num_reports += 1
    for i in content:
      rows.append([name, i["title"], i["stride_category"], i["severity"]])
      vuln_vypr[i["severity"]] += 1
      replit = False
      for id in replit_ids["feature"]:
        if id.startswith(name):
          replit = True
          count_replit_feature += 1
          break
      if not replit:
        for id in replit_ids["normal"]:
          if id.startswith(name):
            replit = True
            break
        if not replit:
          for id in lovable_ids["feature"]:
            if id.startswith(name):
              count_lovable_feature += 1
              break
      if replit:
        vuln_vypr_replit[i["severity"]] += 1
      else:
        vuln_vypr_lovable[i["severity"]] += 1
  else:
      rows.append([name, "", "", ""])

print(vuln_vypr_replit, vuln_vypr_lovable)
print(f"Numbers of test cases were reported with at least one vulnerability: {num_reports}, number without: {tot_reports - num_reports}")

print(f"No. of vulnerabilities in feature: {count_replit_feature + count_lovable_feature}, Replit standing for {count_replit_feature}, Lovable standing for {count_lovable_feature}")

print(len(replit_ids["feature"]), len(replit_ids["normal"]), len(lovable_ids["feature"]), len(lovable_ids["normal"]))

fig1, ax1 = plt.subplots()

xaxis = ["Critical", "High", "Medium", "Low", "Info"]
yaxis1 = [vuln_bearer["critical"], vuln_bearer["high"], vuln_bearer["medium"], vuln_bearer["low"], vuln_bearer["info"]]
bar_labels = ["red, orange, yellow, green, blue"]
bar_colors = ["tab:red", "tab:orange", "y", "tab:green", "tab:blue"]

ax1.bar(xaxis, yaxis1, color=bar_colors)

ax1.set_ylabel("Number of occurrences")
ax1.set_title("Bearer: Vulnerability severities and their occurrences")

fig2, ax2 = plt.subplots()

yaxis2 = [vuln_nikto["critical"], vuln_nikto["high"], vuln_nikto["medium"], vuln_nikto["low"], vuln_nikto["info"]]

ax2.bar(xaxis, yaxis2, color=bar_colors)

ax2.set_ylabel("Number of occurrences")
ax2.set_title("Nikto: Vulnerability severities and their occurrences")

fig3, ax3 = plt.subplots()

yaxis3 = [vuln_vypr["critical"], vuln_vypr["high"], vuln_vypr["medium"], vuln_vypr["low"], vuln_vypr["info"]]

ax3.bar(xaxis, yaxis3, color=bar_colors)

ax3.set_ylabel("Number of occurrences")
ax3.set_title("AI tool: Vulnerability severities and their occurrences")

plt.show()