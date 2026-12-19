#!/usr/bin/env python3
"""Download a Hugging Face repo (or some files of it) into a new, versioned directory and write manifest.json.

    python -I hf_fetch.py --repo Qwen/Qwen3-ASR-1.7B --out /nas/models/qwen3-asr-1.7b-v1
    python -I hf_fetch.py --repo wenet-e2e/wenetspeech --type dataset --include 'data/cuts_TEST_MEETING*' --out ...

Proxy settings come from the environment (source hf_env.sh first). A token (HF_TOKEN or the token file) is only
ever sent to the official endpoint: the script refuses to run with a token when HF_ENDPOINT points elsewhere.
"""
import argparse, datetime, hashlib, json, os, sys


def sha256(path, bs=1 << 22):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(bs), b''):
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', required=True)
    ap.add_argument('--type', default='model', choices=['model', 'dataset', 'space'])
    ap.add_argument('--revision', default=None, help='default: the current commit sha, pinned in the manifest')
    ap.add_argument('--include', action='append', default=None)
    ap.add_argument('--out', required=True)
    ap.add_argument('--license', default='', help='license note to record in the manifest')
    a = ap.parse_args()

    endpoint = os.environ.get('HF_ENDPOINT', 'https://huggingface.co').rstrip('/')
    from huggingface_hub import HfApi, snapshot_download
    from huggingface_hub.utils import get_token
    if get_token() and endpoint != 'https://huggingface.co':
        sys.exit('refusing: a token is present and HF_ENDPOINT is not the official endpoint')
    os.environ.setdefault('HF_HUB_DISABLE_TELEMETRY', '1')

    api = HfApi()
    info = api.repo_info(a.repo, repo_type=a.type, revision=a.revision)
    rev = info.sha
    os.makedirs(a.out, exist_ok=True)
    snapshot_download(a.repo, repo_type=a.type, revision=rev, allow_patterns=a.include, local_dir=a.out,
                      max_workers=8)
    files = []
    for root, _, names in os.walk(a.out):
        if '/.cache' in root or root.endswith('.cache'):
            continue
        for n in sorted(names):
            p = os.path.join(root, n)
            if n == 'manifest.json' and root == a.out:
                continue
            files.append({'path': os.path.relpath(p, a.out), 'bytes': os.path.getsize(p), 'sha256': sha256(p)})
    man = {'source': f'{endpoint} {a.type} {a.repo}', 'revision': rev, 'include': a.include, 'license': a.license,
           'n_files': len(files), 'bytes': sum(f['bytes'] for f in files), 'files': files,
           'fetched_utc': datetime.datetime.utcnow().isoformat() + 'Z', 'script': 'proxy-skill/scripts/hf_fetch.py'}
    with open(os.path.join(a.out, 'manifest.json'), 'w') as f:
        json.dump(man, f, indent=1)
    print(json.dumps({k: man[k] for k in ('source', 'revision', 'n_files', 'bytes')}))


if __name__ == '__main__':
    main()
