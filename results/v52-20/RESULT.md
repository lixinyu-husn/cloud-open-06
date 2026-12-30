# Cloud Result: v52-20

- status: **failed**
- finished: 2026-12-30T03:35:24+00:00
- duration: 0.06s
- files: 1

## Files
- `job.py` (10900 bytes)

## Log tail

```

[stderr]
Traceback (most recent call last):
  File "/home/runner/work/cloud-open-06/cloud-open-06/results/v52-20/job.py", line 199, in <module>
    SPEC = {"domain": "social_v2ex", "category": "text", "base": "https://www.v2ex.com/api/topics/hot.json", "kind": "json_list", "path": {"id": "id", "title": "title", "summary": "content", "url": "url", "author": "member"}, "regex": "", "fields": {}, "queries": ["hot"], "pages": 1, "cloud": true, "bot": false, "prefix": "", "opts": {}, "note": ""}
                                                                                                                                                                                                                                                                                                      ^^^^
NameError: name 'true' is not defined. Did you mean: 'True'?

```