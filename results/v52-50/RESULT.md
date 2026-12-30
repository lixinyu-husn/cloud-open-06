# Cloud Result: v52-50

- status: **failed**
- finished: 2026-12-30T03:42:30+00:00
- duration: 0.06s
- files: 1

## Files
- `job.py` (10917 bytes)

## Log tail

```

[stderr]
Traceback (most recent call last):
  File "/home/runner/work/cloud-open-06/cloud-open-06/results/v52-50/job.py", line 199, in <module>
    SPEC = {"domain": "software_tuna_mirror", "category": "software", "base": "https://mirrors.tuna.tsinghua.edu.cn/", "kind": "html_regex", "path": "", "regex": "href=\"([A-Za-z0-9_.+-]+)/\"", "fields": {}, "queries": ["mirror"], "pages": 1, "cloud": true, "bot": false, "prefix": "https://mirrors.tuna.tsinghua.edu.cn/", "opts": {}, "note": "v51 403，云端重试"}
                                                                                                                                                                                                                                                            ^^^^
NameError: name 'true' is not defined. Did you mean: 'True'?

```