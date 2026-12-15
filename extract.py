#!/usr/bin/env python3
"""Shared secret extractors. One regex set, one dedupe, no I/O.

`detect()` classifies a bare string (used to type a row from an old export);
`Extractor.feed()` pulls every candidate out of a blob of text and drops
repeats of the same secret. Specific patterns run before the generic
`*_API_KEY=` rule, so a labelled AIza lands as google_api_key, not unknown.
"""

from __future__ import annotations

import json
import re
import urllib.parse

# secret_type -> provider label written to the store
PROVIDERS = {
    "google_api_key": "google",
    "github_pat": "github",
    "slack_token": "slack",
    "stripe_key": "stripe",
    "stripe_webhook_secret": "stripe",
    "sendgrid_key": "sendgrid",
    "npm_token": "npm",
    "discord_webhook": "discord",
    "aws_access_key_id": "aws",
    "aws_secret_access_key": "aws",
    "postgres_uri": "postgres",
    "mongo_uri": "mongodb",
    "lemonsqueezy": "lemonsqueezy",
    "xai": "xai",
    "telegram_bot": "telegram",
    "astra_token": "astra",
    "clerk_secret": "clerk",
    "vapi": "vapi",
    "jwt": "jwt",
    "facebook_token": "facebook",
    "tavily": "tavily",
    "nvidia": "nvidia",
    "runpod": "runpod",
    "vast": "vast",
    "lambda": "lambda",
    "tensordock": "tensordock",
    "modal_token_id": "modal",
    "modal_token_secret": "modal",
    "hyperstack": "hyperstack",
    "datacrunch_client_id": "datacrunch",
    "datacrunch_client_secret": "datacrunch",
    "verda": "datacrunch",
    "nebius": "nebius",
    "paperspace": "paperspace",
    "coreweave": "coreweave",
    "prime_intellect": "prime_intellect",
    "shadeform": "shadeform",
    "lium": "lium",
    "apify": "apify",
    "scrapingbee": "scrapingbee", "scraperapi": "scraperapi",
    "brightdata": "brightdata", "zyte": "zyte", "oxylabs": "oxylabs",
    "firecrawl": "firecrawl", "browserbase": "browserbase",
    "diffbot": "diffbot", "scrapingant": "scrapingant",
    "zenrows": "zenrows", "crawlbase": "crawlbase",
    "scrapfly": "scrapfly", "scrapingdog": "scrapingdog",
    "dataforseo": "dataforseo",
    "resend": "resend",
    "replicate": "replicate",
    "shopify": "shopify",
    "discord_bot": "discord",
    "google_oauth_secret": "google",
    "clerk_publishable": "clerk",
    "deepseek": "deepseek",
    "slack_webhook": "slack",
    "openai": "openai",
    "anthropic": "anthropic",
    "openrouter": "openrouter",
    "groq": "groq",
    # providers added by the unknown-identification pass (2026-11-29): each was
    # proven with an auth-only read on a live key before the validator landed.
    "cohere": "cohere",
    "elevenlabs": "elevenlabs",
    "mistral": "mistral",
    "newsapi": "newsapi",
    "openweathermap": "openweathermap",
    "tmdb": "tmdb",
    "pinecone": "pinecone",
    "serper": "serper",
    "serpapi": "serpapi",
    "finnhub": "finnhub",
    "together": "together",
    "deepgram": "deepgram",
    "assemblyai": "assemblyai",
    "langfuse": "langfuse",
    "huggingface": "huggingface",
    "pexels": "pexels",
    "fmp": "fmp",
    "twelvedata": "twelvedata",
    "fred": "fred",
    "coingecko": "coingecko",
    "gnews": "gnews",
    "cerebras": "cerebras",
    "roboflow": "roboflow",
    "mapbox": "mapbox",
    "deepl": "deepl",
    "brevo": "brevo",
    "pushover": "pushover",
    "pushover_token": "pushover",
    "twilio": "twilio",
    "twilio_auth_token": "twilio",
    "livekit": "livekit",
    "livekit_api_secret": "livekit",
    "sarvam": "sarvam",
    "cartesia": "cartesia",
    "cloudinary_secret": "cloudinary",
    "supabase_service_role": "supabase",
    "openai_compatible": "openai_compatible",
    "agentrouter": "agentrouter", "dashscope": "dashscope", "bedrock": "bedrock",
    "amd_rc": "amd", "anoman": "anoman", "apinex": "apinex", "axforge": "axforge",
    "baidu_qianfan": "baidu", "bazaarlink": "bazaarlink", "beatapi": "beatapi",
    "bf16": "bf16", "cerebras": "cerebras", "cheapllm": "cheapllm", "chutes": "chutes",
    "cleanapis": "cleanapis", "cloudflare_token": "cloudflare", "coreai": "coreai",
    "deepinfra": "deepinfra", "euri": "euri", "exosai": "exosai",
    "experiential": "experiential", "fikra": "fikra", "fireworks": "fireworks",
    "fortytwo": "fortytwo", "freeai": "freeai", "freeinference": "freeinference",
    "freemodel": "freemodel", "gonka": "gonka", "inferbase": "inferbase",
    "inferencenet": "inferencenet", "kado": "kado", "kiosapi": "kiosapi",
    "liquid": "liquid", "llmkiwi": "llmkiwi", "llmtr": "llmtr",
    "meta_model": "meta", "minimax": "minimax", "mixlayer": "mixlayer",
    "modelscope": "modelscope", "moonshot": "moonshot", "nabh": "nabh",
    "nagaai": "nagaai", "nanogpt": "nanogpt", "nararouter": "nararouter",
    "neosantara": "neosantara", "novai": "novai", "numes_mgmt": "numes",
    "opencode": "opencode", "thesys": "thesys", "orcarouter": "orcarouter",
    "packetai": "packetai", "plugsky": "plugsky", "runcrate": "runcrate",
    "sideren": "sideren", "synthetic": "synthetic", "tencent_tokenplan": "tencent",
    "tokenharbor": "tokenharbor", "tokenrouter": "tokenrouter", "upstage": "upstage",
    "vercel_ai": "vercel", "xiaomi_tokenplan": "xiaomi", "yeta": "yeta",
    "zai": "zai", "zenmux": "zenmux", "private_key": "private_key",
    # 2026-12-14 unknown-pile conformance: distinctive-prefix vendors added
    # (docs + bogus-bearer canaries; see validate.py validators). Env-only
    # types are listed too so provider_for() never falls back to "generic"
    # for a typed row.
    "sentry_token": "sentry", "mailgun_key": "mailgun",
    "mailgun_pubkey": "mailgun", "okta_token": "okta", "sonar": "sonarcloud",
    "perplexity": "perplexity", "llamacloud": "llamacloud",
    "hubspot_token": "hubspot", "brevo_smtp": "brevo",
    "bitbucket_app_password": "bitbucket", "bitbucket_api_token": "bitbucket",
    "square_token": "square", "square_oauth_secret": "square",
    "gitlab_pat": "gitlab", "gitlab_cicd_token": "gitlab",
    "docker_pat": "docker", "ai71_key": "ai71", "neon_password": "neon",
    "google_client_id": "google",
    "nasa_key": "nasa", "alphavantage_key": "alphavantage",
    "tushare_token": "tushare", "revenuecat_secret": "revenuecat",
    "betterstack_token": "betterstack", "langsmith_key": "langchain",
    "snyk_token": "snyk", "unsplash_access_key": "unsplash",
    "pollinations_key": "pollinations", "novita_key": "novita",
    "postmark_key": "postmark", "binance_key": "binance",
    "binance_secret": "binance", "twitch_client_secret": "twitch",
    "jenkins_token": "jenkins", "influxdb_token": "influxdb",
    "qdrant_key": "qdrant", "weaviate_key": "weaviate",
    "upstash_rest_token": "upstash", "zilliz_token": "zilliz",
    "milvus_key": "milvus", "pipedream_client_secret": "pipedream",
    "pipedream_webhook_secret": "pipedream", "payhere_secret": "payhere",
    "overleaf_secret": "overleaf", "dagshub_token": "dagshub",
    "proxycheck_key": "proxycheck", "coindcx_key": "coindcx",
    "coindcx_secret": "coindcx", "r2_secret": "cloudflare",
    "r2_key_id": "cloudflare",
    "unknown": "generic",
}

# (type, compiled pattern, min_len, max_len) — order matters.
FINDERS: list[tuple[str, re.Pattern, int, int]] = [
    ("google_api_key", re.compile(r"(?<![0-9A-Za-z_\-])AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"), 39, 39),
    ("github_pat", re.compile(r"(?<![0-9A-Za-z_])(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36,255}"), 40, 300),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{50,255}"), 60, 300),
    ("slack_token", re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,120}"), 14, 200),
    ("stripe_key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,120}"), 32, 200),
    # Stripe endpoint signing secret. Not usable as an API key (no auth read),
    # but it is a real distinct secret worth tracking separately from
    # stripe_key; 14 of them were sitting in `unknown`.
    ("stripe_webhook_secret", re.compile(r"(?<![A-Za-z0-9_-])whsec_[A-Za-z0-9]{24,120}(?![A-Za-z0-9_-])"), 30, 125),
    ("sendgrid_key", re.compile(r"SG\.[A-Za-z0-9_\-]{16,64}\.[A-Za-z0-9_\-]{16,64}"), 40, 200),
    ("npm_token", re.compile(r"npm_[A-Za-z0-9]{36}"), 40, 40),
    ("discord_webhook", re.compile(
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,25}/[A-Za-z0-9_\-]{30,120}"), 40, 220),
    ("slack_webhook", re.compile(
        r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,90}"), 40, 130),
    ("aws_access_key_id", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"), 20, 20),
    ("postgres_uri", re.compile(r"postgres(?:ql)?://[^\s\"'<>`]{10,300}"), 14, 300),
    ("mongo_uri", re.compile(r"mongodb(?:\+srv)?://[^\s\"'<>`]{10,300}"), 14, 300),
    ("lemonsqueezy", re.compile(r"lsv2_(?:pt|sk)_[A-Za-z0-9_]{20,80}"), 25, 120),
    ("xai", re.compile(r"xai-[A-Za-z0-9]{40,120}"), 44, 140),
    ("telegram_bot", re.compile(r"\d{8,12}:[A-Za-z0-9_-]{20,60}"), 30, 80),
    ("astra_token", re.compile(r"AstraCS:[A-Za-z0-9+:/=_-]{60,140}"), 70, 160),
    ("cerebras", re.compile(r"(?<![A-Za-z0-9_-])csk[-_][A-Za-z0-9_\-]{48}(?![A-Za-z0-9_-])"), 52, 52),
    ("clerk_secret", re.compile(r"(?<![A-Za-z0-9_-])csk[-_][A-Za-z0-9]{20,90}(?![A-Za-z0-9])"), 24, 110),
    ("vapi", re.compile(r"vapi_secret_[A-Za-z0-9_]{20,80}"), 32, 100),
    ("facebook_token", re.compile(r"EAA[A-Za-z0-9]{50,300}"), 53, 320),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 40, 2000),
    ("openrouter", re.compile(r"sk-or-v1-[A-Za-z0-9]{20,120}"), 30, 140),
    ("groq", re.compile(r"gsk_[A-Za-z0-9]{40,120}"), 44, 130),
    # AI Studio keys minted after the AIza format: AQ.Ab8... (still ?key= auth)
    ("google_api_key", re.compile(r"AQ\.[A-Za-z0-9_\-]{40,120}"), 43, 130),
    ("anthropic", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,200}"), 30, 220),
    # DeepSeek: sk- + 32 hex. Must sit above the generic sk- rule.
    ("deepseek", re.compile(r"(?<![A-Za-z0-9_-])sk-[a-f0-9]{32}(?![A-Za-z0-9_-])"), 35, 35),
    ("tavily", re.compile(r"tvly-(?:dev-)?[A-Za-z0-9]{20,64}"), 25, 80),
    ("nvidia", re.compile(r"nvapi-[A-Za-z0-9_\-]{40,80}"), 46, 90),
    ("runpod", re.compile(r"rpa_[A-Za-z0-9_\-]{16,120}"), 20, 140),
    ("modal_token_id", re.compile(r"ak-[A-Za-z0-9]{16,100}"), 20, 120),
    ("modal_token_secret", re.compile(r"as-[A-Za-z0-9]{16,100}"), 20, 120),
    ("apify", re.compile(r"apify_api_[A-Za-z0-9]{30,45}"), 40, 60),
    ("resend", re.compile(r"re_[A-Za-z0-9]{20,40}"), 23, 45),
    ("replicate", re.compile(r"r8_[A-Za-z0-9]{30,50}"), 33, 55),
    ("shopify", re.compile(r"shp(?:at|ca|ss)_[A-Za-z0-9]{32,40}"), 38, 50),
    ("discord_bot", re.compile(r"[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,40}"), 59, 80),
    # Provider-prefixed shapes proven live in the 2026-11-29 unknown pass.
    ("elevenlabs", re.compile(r"(?<![A-Za-z0-9_-])sk_[0-9a-f]{48}(?![A-Za-z0-9_-])"), 51, 51),
    ("together", re.compile(r"tgp_v1_[A-Za-z0-9_\-]{30,80}"), 38, 90),
    ("langfuse", re.compile(r"(?<![A-Za-z0-9_-])sk-lf-[0-9a-f-]{36}(?![A-Za-z0-9_-])"), 42, 42),
    ("google_oauth_secret", re.compile(r"(?<![A-Za-z0-9_-])GOCSPX-[A-Za-z0-9_\-]{28}(?![A-Za-z0-9_-])"), 35, 35),
    # 2026-12-14 unknown-pile conformance: distinctive prefixes researched
    # per-vendor (docs + bogus-bearer canaries in validate.py). Charsets are
    # the REAL ones verified against pile rows: Cartesia bodies are mixed
    # b64-ish under sk_car_ (not hex), HubSpot/Brevo bodies contain dashes.
    # Bare hex/alnum/uuid shapes deliberately get NO finder here (5+ owners
    # each); those vendors are env-name typed via ENV_TYPES instead.
    ("sentry_token", re.compile(r"(?<![A-Za-z0-9_-])sntry(?:s|m|c)_[A-Za-z0-9+/=]{10,}_[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/=])"), 45, 400),
    ("sentry_token", re.compile(r"(?<![A-Za-z0-9_-])sntryu_[0-9a-f]{64}(?![0-9a-f])"), 71, 71),
    ("mailgun_key", re.compile(r"(?<![A-Za-z0-9_-])key-[0-9a-z]{32}(?![0-9a-z])"), 36, 36),
    ("mailgun_pubkey", re.compile(r"(?<![A-Za-z0-9_-])pubkey-[0-9a-z]{32}(?![0-9a-z])"), 39, 39),
    ("okta_token", re.compile(r"(?<![A-Za-z0-9_-])00[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])"), 42, 42),
    ("sonar", re.compile(r"(?<![A-Za-z0-9_-])sqa_[0-9a-f]{40}(?![0-9a-f])"), 44, 44),
    ("perplexity", re.compile(r"(?<![A-Za-z0-9_-])pplx-[A-Za-z0-9]{48}(?![A-Za-z0-9])"), 53, 53),
    ("llamacloud", re.compile(r"(?<![A-Za-z0-9_-])llx-[A-Za-z0-9]{48}(?![A-Za-z0-9])"), 52, 52),
    ("cartesia", re.compile(r"(?<![A-Za-z0-9_-])sk_[A-Za-z0-9_\-]{26}(?![A-Za-z0-9_\-])"), 29, 29),
    ("hubspot_token", re.compile(r"(?<![A-Za-z0-9_-])pat-na[12]-[A-Za-z0-9_\-]{36}(?![A-Za-z0-9_\-])"), 44, 44),
    ("brevo_smtp", re.compile(r"(?<![A-Za-z0-9_-])xsmtpsib-[A-Za-z0-9_\-]{81}(?![A-Za-z0-9_\-])"), 90, 90),
    ("supabase_service_role", re.compile(r"(?<![A-Za-z0-9_-])sb_secret_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"), 29, 200),
    ("bitbucket_app_password", re.compile(r"(?<![A-Za-z0-9_-])ATBB[A-Za-z0-9]{32}(?![A-Za-z0-9])"), 36, 36),
    ("bitbucket_api_token", re.compile(r"(?<![A-Za-z0-9_-])ATATT3xFfGF0[A-Za-z0-9_=-]{20,}(?![A-Za-z0-9_=-])"), 40, 400),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9_-])xapp-[0-9A-Za-z-]{10,120}(?![A-Za-z0-9-])"), 15, 125),
    ("shopify", re.compile(r"(?<![A-Za-z0-9_-])shppa_[0-9a-f]{32}(?![0-9a-f])"), 38, 38),
    ("square_token", re.compile(r"(?<![A-Za-z0-9_-])sq0atp-[0-9A-Za-z_-]{22}(?![0-9A-Za-z_-])"), 29, 29),
    ("square_oauth_secret", re.compile(r"(?<![A-Za-z0-9_-])sq0csp-[0-9A-Za-z_-]{43}(?![0-9A-Za-z_-])"), 50, 50),
    ("gitlab_pat", re.compile(r"(?<![A-Za-z0-9_-])glpat-[0-9A-Za-z_-]{20}(?![0-9A-Za-z_-])"), 26, 26),
    ("gitlab_cicd_token", re.compile(r"(?<![A-Za-z0-9_-])glcbt-[0-9A-Za-z]{1,5}_[0-9A-Za-z_-]{20,}(?![0-9A-Za-z_-])"), 27, 120),
    ("docker_pat", re.compile(r"(?<![A-Za-z0-9_-])dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,64}(?![A-Za-z0-9_-])"), 29, 73),
    ("ai71_key", re.compile(r"(?<![A-Za-z0-9_-])(?:api71|ai71)-[A-Za-z0-9]{40}(?![A-Za-z0-9])"), 45, 46),
    ("neon_password", re.compile(r"(?<![A-Za-z0-9_-])npg_[A-Za-z0-9]{12}(?![A-Za-z0-9])"), 16, 16),
    # OAuth client *id* (identifier, not a secret); terminal by design.
    ("google_client_id", re.compile(r"(?<![0-9A-Za-z_\-])\d{12}-[a-z0-9]{32}\.apps\.googleusercontent\.com(?![0-9A-Za-z_\-])"), 72, 72),
    ("clerk_publishable", re.compile(r"pcsk_[A-Za-z0-9_]{60,120}"), 70, 130),
    # 2026-12-11 provider pass: distinctive prefixes researched per-provider
    # (docs + live 401-on-bogus validator checks). Bare sk-/hex formats with
    # no distinctive prefix stay with the generic sk- finder below and are
    # only separable by env-name context, not by shape.
    ("private_key", re.compile(r"-----BEGIN ((?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY)-----[\s\S]{0,12000}?-----END \1-----", re.S), 80, 12000),
    ("agentrouter", re.compile(r"(?<![A-Za-z0-9_-])sk-ar-[A-Za-z0-9_\-]{16,80}(?![A-Za-z0-9_-])"), 22, 86),
    ("dashscope", re.compile(r"(?<![A-Za-z0-9_-])(?:sk-ws-|sk-sp-)[A-Za-z0-9_\-]{20,200}(?![A-Za-z0-9_-])"), 26, 206),
    ("bedrock", re.compile(r"(?<![A-Za-z0-9+/_-])ABSKQmVkcm9ja0FQSUtleS[A-Za-z0-9+/]+={0,2}(?![A-Za-z0-9+/=])"), 60, 180),
    ("amd_rc", re.compile(r"(?<![A-Za-z0-9_-])rc-[0-9a-f]{48}(?![A-Za-z0-9_-])"), 51, 51),
    ("anoman", re.compile(r"(?<![A-Za-z0-9_-])anm-sk-[A-Za-z0-9+/=_\\-]{40,120}(?![A-Za-z0-9_-])"), 47, 127),
    ("apinex", re.compile(r"(?<![A-Za-z0-9_-])sk-apx-?[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("axforge", re.compile(r"(?<![A-Za-z0-9_-])orx_live_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 25, 129),
    ("baidu_qianfan", re.compile(r"(?<![A-Za-z0-9_-])bce-v3/ALTAK-[A-Za-z0-9]{21}/[A-Za-z0-9]{40}(?![A-Za-z0-9_-])"), 75, 75),
    ("bazaarlink", re.compile(r"(?<![A-Za-z0-9_-])sk-bl-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("beatapi", re.compile(r"(?<![A-Za-z0-9_-])nap_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("bf16", re.compile(r"(?<![A-Za-z0-9_-])sk-bf16-v1-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 27, 131),
    ("cheapllm", re.compile(r"(?<![A-Za-z0-9_-])sk-cheap-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 25, 129),
    ("chutes", re.compile(r"(?<![A-Za-z0-9_-])cpk_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("cleanapis", re.compile(r"(?<![A-Za-z0-9_-])cc_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 19, 123),
    ("cloudflare_token", re.compile(r"(?<![A-Za-z0-9_-])cf(?:at|ut|k)_[A-Za-z0-9_\\-]{40,80}(?![A-Za-z0-9_-])"), 44, 85),
    ("coreai", re.compile(r"(?<![A-Za-z0-9_-])cai_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("deepinfra", re.compile(r"(?<![A-Za-z0-9_-])sk-di-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("euri", re.compile(r"(?<![A-Za-z0-9_-])euri-sk_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 24, 128),
    ("exosai", re.compile(r"(?<![A-Za-z0-9_-])sk-mi-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("experiential", re.compile(r"(?<![A-Za-z0-9_-])xpl_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("fikra", re.compile(r"(?<![A-Za-z0-9_-])fk_live_[A-Za-z0-9]{48,80}(?![A-Za-z0-9_-])"), 56, 88),
    ("fireworks", re.compile(r"(?<![A-Za-z0-9_-])fw_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 19, 123),
    ("fortytwo", re.compile(r"(?<![A-Za-z0-9_-])sk-ft-v1-[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 25, 169),
    ("freeai", re.compile(r"(?<![A-Za-z0-9_-])sk-free-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 24, 128),
    ("freeinference", re.compile(r"(?<![A-Za-z0-9_-])hyi-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("freemodel", re.compile(r"(?<![A-Za-z0-9_-])fm_[0-9a-f]{48}(?![A-Za-z0-9_-])"), 51, 51),
    ("gonka", re.compile(r"(?<![A-Za-z0-9_-])gnk-prx-[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 24, 168),
    ("inferbase", re.compile(r"(?<![A-Za-z0-9_-])inf_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("inferencenet", re.compile(r"(?<![A-Za-z0-9_-])inf_sk_[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 23, 167),
    ("kado", re.compile(r"(?<![A-Za-z0-9_-])kado_live_(?:byok_)?[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 26, 180),
    ("kiosapi", re.compile(r"(?<![A-Za-z0-9_-])kios_live_[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 27, 171),
    ("liquid", re.compile(r"(?<![A-Za-z0-9_-])liquid_[A-Za-z0-9_\\-]{24,80}(?![A-Za-z0-9_-])"), 31, 87),
    ("llmkiwi", re.compile(r"(?<![A-Za-z0-9_-])sk_kiwi_[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 25, 169),
    ("llmtr", re.compile(r"(?<![A-Za-z0-9_-])llmtr-[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 22, 166),
    ("meta_model", re.compile(r"(?<![A-Za-z0-9_-])LLM_[0-9]+_[A-Za-z0-9_\\-]{16,160}(?![A-Za-z0-9_-])"), 22, 220),
    ("minimax", re.compile(r"(?<![A-Za-z0-9_-])sk-(?:cp|api)-[A-Za-z0-9_\\-]{20,200}(?![A-Za-z0-9_-])"), 26, 208),
    ("mixlayer", re.compile(r"(?<![A-Za-z0-9_-])sk_mxl_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("moonshot", re.compile(r"(?<![A-Za-z0-9_-])sk-ms-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("modelscope", re.compile(r"(?<![A-Za-z0-9_-])ms-[A-Za-z0-9][A-Za-z0-9_\\-]{11,119}(?![A-Za-z0-9_-])"), 15, 123),
    ("nabh", re.compile(r"(?<![A-Za-z0-9_-])nbh_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("nagaai", re.compile(r"(?<![A-Za-z0-9_-])ng-[A-Za-z0-9_\\-]{32}(?![A-Za-z0-9_-])"), 35, 35),
    ("nanogpt", re.compile(r"(?<![A-Za-z0-9_-])sk-nano-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![A-Za-z0-9_-])"), 44, 44),
    ("nararouter", re.compile(r"(?<![A-Za-z0-9_-])sk-nry-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("neosantara", re.compile(r"(?<![A-Za-z0-9_-])nsk_(?:mcp_)?[0-9a-f]{32}(?![A-Za-z0-9_-])"), 36, 44),
    ("novai", re.compile(r"(?<![A-Za-z0-9_-])nvai-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 21, 125),
    ("numes_mgmt", re.compile(r"(?<![A-Za-z0-9_-])mk-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 19, 123),
    ("opencode", re.compile(r"(?<![A-Za-z0-9_-])oc_sk_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 22, 126),
    ("thesys", re.compile(r"(?<![A-Za-z0-9_-])sk-th-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("orcarouter", re.compile(r"(?<![A-Za-z0-9_-])sk-orca-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 24, 128),
    ("packetai", re.compile(r"(?<![A-Za-z0-9_-])hai_tf-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("plugsky", re.compile(r"(?<![A-Za-z0-9_-])sk-live-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 24, 128),
    ("runcrate", re.compile(r"(?<![A-Za-z0-9_-])rc_live_[A-Za-z0-9_\\-]{32,80}(?![A-Za-z0-9_-])"), 40, 88),
    ("sideren", re.compile(r"(?<![A-Za-z0-9_-])sdn_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("synthetic", re.compile(r"(?<![A-Za-z0-9_-])syn_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("tencent_tokenplan", re.compile(r"(?<![A-Za-z0-9_-])sk-tp-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 23, 127),
    ("tokenharbor", re.compile(r"(?<![A-Za-z0-9_-])thk_live_[A-Za-z0-9_\\-]{64}(?![A-Za-z0-9_-])"), 73, 73),
    ("tokenrouter", re.compile(r"(?<![A-Za-z0-9_-])tr_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 19, 123),
    ("upstage", re.compile(r"(?<![A-Za-z0-9_-])up_[A-Za-z0-9]{16,80}(?![A-Za-z0-9_-])"), 19, 83),
    ("vercel_ai", re.compile(r"(?<![A-Za-z0-9_-])vck_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("xiaomi_tokenplan", re.compile(r"(?<![A-Za-z0-9_-])(?:tp|ttp)-[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 19, 124),
    ("yeta", re.compile(r"(?<![A-Za-z0-9_-])ymk_[A-Za-z0-9_\\-]{16,120}(?![A-Za-z0-9_-])"), 20, 124),
    ("zai", re.compile(r"(?<![0-9a-fA-F])[0-9a-f]{32}\.[A-Za-z0-9]{16}(?![A-Za-z0-9])"), 49, 49),
    ("zenmux", re.compile(r"(?<![A-Za-z0-9_-])sk-(?:ss|ai)-v1-[A-Za-z0-9_\\-]{20,120}(?![A-Za-z0-9_-])"), 28, 130),
    ("openai", re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj|svcacct)-[A-Za-z0-9_\-]{20,180}(?![A-Za-z0-9_-])"), 40, 220),
    ("openai", re.compile(r"y?sk-proj-[A-Za-z0-9_\-]{20,180}"), 41, 220),
    ("openai", re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{20,180}"), 20, 220),
    # Additional provider patterns with distinctive prefixes
    ("huggingface", re.compile(r"hf_[A-Za-z0-9]{30,80}"), 33, 83),
    ("coingecko", re.compile(r"CG-[A-Za-z0-9]{30,60}"), 33, 63),
    ("mapbox", re.compile(r"(?:pk|sk)\.[A-Za-z0-9]{60,120}"), 63, 123),
    # Generic bearer-token providers (no distinctive prefix) are detected via
    # ENV_TYPES in generic assignment: cohere, mistral, newsapi, openweathermap,
    # tmdb, pinecone, serper, serpapi, finnhub, together, deepgram, assemblyai,
    # langfuse, pexels, fmp, twelvedata, fred, gnews, cerebras, roboflow,
    # deepl, nebius, brevo, pushover_token, scrapingbee, scraperapi, brightdata,
    # zyte, oxylabs, firecrawl, browserbase, diffbot, scrapingant, zenrows,
    # crawlbase, scrapfly, scrapingdog, dataforseo, twilio_auth_token,
    # livekit_api_secret, sarvam, cartesia, cloudinary_secret, openai_compatible
    ]

# Generic assignment: NAME=value where NAME looks like a credential variable.
GENERIC_RX = re.compile(
    r"(?:^|[\s{,;])(?P<name>[A-Za-z][A-Za-z0-9_]{2,60}"
    r"(?:_API_KEY|_TOKEN_ID|_TOKEN|_CLIENT_SECRET|_CLIENT_ID|_SECRET_KEY|_SECRET|_ACCESS_KEY|_PASSWORD|_PASS|_WEBHOOK_URL))"
    r"\s*[:=]\s*[\"']?(?P<val>[A-Za-z0-9_.\-:/+%]{12,1200})",
    re.M,
)

HARD_PLACEHOLDERS = ("xxxx", "your", "placeholder", "changeme",
                     "redacted", "dummy", "***", "...", "<")

# Placeholder strings that survive the pattern match. Applied to unclassified
# captures only: a real discord webhook starts with https:// and a real key can
# start with almost anything, so these are junk markers, not key rules.
JUNK_PREFIX = (
    "replace-with", "replace-", "change-this", "change-me", "test-secret",
    "super-secret", "superduper", "super_secret", "process.env.", "st.",
    "secrets.", "settings", "warnings.", "./path", "/tmp/", "webhook-secr",
    "whisper_proc", "um-token-sim", "you-google", "your-", "https://",
    "http://local", "http://comfy", "http://localhost", "api_key", "apikey",
    "token_", "secret_", "openai-api-k", "openai-secre", "gemini-api-k",
    "gemini-api-", "GEMINI_API_K", "TWILIO_AUTH_", "groq-api-key",
    "tavily-api-k", "123456:ABC-D", "op://", "dev-secret", "dev-client",
    "dev-token", "dev-only", "my-secret", "my-secret-key", "choose-", "friend",
    "my-", "test-", "demo-", "sample-", "hf-", "tts_", "supersec", "not-",
    # 2026-12-14 unknown-backlog audit. Only markers that cannot be the head
    # of a real credential are here — no bare "some-"/"any-"/"change-", which
    # would eat legitimate values.
    "local-", "fixture-", "synthetic-", "fake-", "existing_", "ci-",
    "mock-secret", "mock_key", "mock-key", "mockapi", "dummy-secret",
    "placeholder-", "example-secret", "example-key", "testing-", "deploy-",
    "dev-jwt", "dev-access", "insecure-", "gen-lang-client", "aidar-",
    "nextauth-secret", "bitforward-", "commandskill_", "validatedenv.",
    "ssl-com", "sanity-project-", "supabase-anon-key-", "***", "...",
    "<", "{{", "um-segredo", "uma-senha", "una-contrasena",
    "blah-blah", "base64-encoded", "keycloak-", "wallet-app-",
    "mock-secret-key", "some-secret", "any-secret", "qwerty", "abcd1234",
)

INTERNAL_HOSTS = ("host", "localhost", "127.0.0.1", "::1", "db", "postgres",
                  "postgresql", "mongo", "mongodb", "database", "redis")

# The other half of an AWS pair. The secret access key has no prefix, so the
# only reliable read is the variable name or raw adjacency to the id.
AWS_SECRET_RX = re.compile(
    r"(?:aws_?)?secret_?access_?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
    re.I)
AWS_TOKEN_RX = re.compile(
    r"(?:aws_?)?(?:session|security)_?token[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=_-]{80,2500})",
    re.I)
BARE40_RX = re.compile(r"(?<![A-Za-z0-9/+=])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")
AWS_ID_RX = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")

PUBLIC_SUFFIX = (".supabase.co", ".neon.tech", ".mongodb.net", ".rds.amazonaws.com",
                 ".azure.com", ".render.com", ".railway.app", ".fly.dev", ".aivencloud.com",
                 ".digitalocean.com", ".linode.com")

STRIP = "-_.,;:'\"`)`}]"
# Finder matches are regex-pinned tokens: `-`/`_` are legal key chars and can
# be the final char (a 39-char AIza ending in `_` became 38 chars and dead).
# Only prose punctuation that no finder admits at the tail gets stripped here.
FINDER_STRIP = ".,;:'\"`)`}]"

# Opaque GPU-provider keys cannot be identified from the value, only from the
# variable name. These names are common in .env files and Helm/compose configs.
GPU_ENV_TYPES = {
    "RUNPOD_API_KEY": "runpod",
    "VAST_API_KEY": "vast", "VAST_AI_API_KEY": "vast",
    "LAMBDA_API_KEY": "lambda", "LAMBDA_LABS_API_KEY": "lambda",
    "TENSORDOCK_API_KEY": "tensordock", "TENSORDOCK_TOKEN": "tensordock",
    "MODAL_TOKEN_ID": "modal_token_id",
    "MODAL_TOKEN_SECRET": "modal_token_secret",
    "HYPERSTACK_API_KEY": "hyperstack",
    "DATACRUNCH_CLIENT_ID": "datacrunch_client_id",
    "DATACRUNCH_CLIENT_SECRET": "datacrunch_client_secret",
    "NEBIUS_API_KEY": "nebius", "NEBIUS_IAM_TOKEN": "nebius",
    "PAPERSERVICES_API_KEY": "paperspace", "PAPERSPACE_API_KEY": "paperspace",
    "COREWEAVE_API_KEY": "coreweave", "CW_API_KEY": "coreweave",
    "PRIME_INTELLECT_API_KEY": "prime_intellect", "PRIME_API_KEY": "prime_intellect",
    "SHADEFORM_API_KEY": "shadeform", "LIUM_API_KEY": "lium",
}

SCRAPE_ENV_TYPES = {
    "APIFY_API_KEY": "apify", "APIFY_TOKEN": "apify",
    "SCRAPINGBEE_API_KEY": "scrapingbee",
    "SCRAPERAPI_KEY": "scraperapi", "SCRAPER_API_KEY": "scraperapi",
    "SCRAPERAPI_API_KEY": "scraperapi",
    "BRIGHTDATA_API_KEY": "brightdata", "BRIGHT_DATA_API_KEY": "brightdata",
    "BRIGHTDATA_TOKEN": "brightdata", "BRIGHT_DATA_TOKEN": "brightdata",
    "ZYTE_API_KEY": "zyte", "OXYLABS_API_KEY": "oxylabs",
    "FIRECRAWL_API_KEY": "firecrawl",
    "BROWSERBASE_API_KEY": "browserbase",
    "DIFFBOT_API_KEY": "diffbot",
    "SCRAPINGANT_API_KEY": "scrapingant",
    "ZENROWS_API_KEY": "zenrows",
    "CRAWLBASE_TOKEN": "crawlbase", "CRAWLBASE_JS_TOKEN": "crawlbase",
    "SCRAPFLY_API_KEY": "scrapfly",
    "SCRAPINGDOG_API_KEY": "scrapingdog",
    "DATAFORSEO_PASSWORD": "dataforseo",
    "SERPER_API_KEY": "serper", "SERPAPI_API_KEY": "serpapi",
}

GPU_PAIRS = {
    "modal_token_id": ("MODAL_TOKEN_SECRET", "token_secret"),
    "modal_token_secret": ("MODAL_TOKEN_ID", "token_id"),
    "datacrunch_client_id": ("DATACRUNCH_CLIENT_SECRET", "client_secret"),
    "datacrunch_client_secret": ("DATACRUNCH_CLIENT_ID", "client_id"),
}
ENV_TYPES = {**GPU_ENV_TYPES, **SCRAPE_ENV_TYPES}

# 2026-12-14 pair-chase PARTNER halves. A client_id / account_sid /
# cloud_name / api_key / key_id is an identifier, not a credential, but it
# is the only safe signal that a neighbouring secret belongs to that
# provider, and the pair chasers (shopify_pairs.py / binance_pairs.py /
# the validate_partner_pairs + validate_oauth_pairs readers) consume it as
# meta. Each type below has a validator whose no-partner path returns
# unverified and makes no request, so a bare identifier never earns a
# verdict it cannot support: it only gets the row typed and chasable.
PAIR_ENV_TYPES = {
    # partner halves for oauth client_credentials secrets
    "TWITCH_CLIENT_ID": "twitch_client_id",
    "DISCORD_CLIENT_ID": "discord_client_id",
    "PAYPAL_CLIENT_ID": "paypal_client_id",
    "GITHUB_CLIENT_ID": "github_client_id",
    # partner halves for basic-auth secrets
    "TWILIO_ACCOUNT_SID": "twilio_account_sid", "TWILIO_SID": "twilio_account_sid",
    "RAZORPAY_KEY_ID": "razorpay_key_id",
    "CLOUDINARY_CLOUD_NAME": "cloudinary_cloud_name",
    "CLOUDINARY_API_KEY": "cloudinary_api_key",
    # twitter oauth1 consumer key half (the secret half is the type below)
    "TWITTER_CONSUMER_KEY": "twitter_consumer_key",
    "TWITTER_API_KEY": "twitter_consumer_key",
    "TWITTER_APP_KEY": "twitter_consumer_key",
}
ENV_TYPES = {**ENV_TYPES, **PAIR_ENV_TYPES}

# 2026-12-14 unknown-backlog audit: ENV_TYPES covered GPU + scraping
# providers only, so the largest context-named cluster in reality — AI
# gateways, infra, DB and auth services, which HAVE validators — fell
# through to `unknown` and never got a check. Each entry below names a type
# that already exists in validate.VALIDATORS or is terminal (documented as
# needing a pair/host), so nothing here invents an uncheckable verdict.
# NOTE: every value here must be a type that already has a validator in
# validate.VALIDATORS or is documented terminal. Names invented freely
# (nextauth/session_secret/supabase_anon_key/twilio_account_sid/
# paypal_client_secret) would land in `unknown` again and gain nothing, so
# they deliberately reuse an existing type whose "unverified" note names the
# missing pair/host honestly.
MISC_ENV_TYPES = {
    # auth / session: bare app secrets deliberately NOT mapped here.
    # 2026-12-14: NEXTAUTH_SECRET/AUTH_SECRET/SESSION_SECRET/JWT_SECRET*
    # pointed at "jwt", whose decode-once validator marks any non-JWT
    # blob dead -- that would kill ~750 real app secrets that happen to
    # be 32-64 char strings. They stay `unknown` (terminal) instead:
    # unprovable alone, but not dead either.
    # db / infra
    "SENDGRID_API_KEY": "sendgrid_key", "SENDGRID_KEY": "sendgrid_key",
    "PINECONE_API_KEY": "pinecone", "PINECONE_KEY": "pinecone",
    "PINECONE_ENVIRONMENT": "pinecone",
    "TWILIO_AUTH_TOKEN": "twilio_auth_token", "TWILIO_API_KEY": "twilio_auth_token",
    # TWILIO_ACCOUNT_SID/TWILIO_SID removed 2026-12-14: a SID (AC...) is an
    # identifier, not the secret; typing it twilio_auth_token proved nothing.
    "SUPABASE_SERVICE_ROLE_KEY": "supabase_service_role",
    "SUPABASE_SERVICE_KEY": "supabase_service_role",
    "SUPABASE_ANON_KEY": "supabase_service_role",
    "CLOUDFLARE_API_TOKEN": "cloudflare_token", "CLOUDFLARE_API_KEY": "cloudflare_token",
    "CLOUDFLARE_GLOBAL_API_KEY": "cloudflare_token",
    "CF_API_TOKEN": "cloudflare_token",
    "OPENWEATHERMAP_API_KEY": "openweathermap", "OPENWEATHER_API_KEY": "openweathermap",
    "OWM_API_KEY": "openweathermap",
    "ELEVENLABS_API_KEY": "elevenlabs", "ELEVEN_LABS_API_KEY": "elevenlabs",
    "XI_API_KEY": "elevenlabs",
    "LANGFUSE_SECRET_KEY": "langfuse", "LANGFUSE_API_KEY": "langfuse",
    # LANGFUSE_PUBLIC_KEY removed 2026-12-14: pk-lf- is the publishable
    # half; typing it langfuse let the secret validator 401-dead it.
    "DATAFORSEO_PASSWORD": "dataforseo", "DATAFORSEO_API_KEY": "dataforseo",
    "NEWSAPI_API_KEY": "newsapi", "NEWS_API_KEY": "newsapi",
    "TMDB_API_KEY": "tmdb", "MOVIEDB_API_KEY": "tmdb",
    "PEXELS_API_KEY": "pexels", "FMP_API_KEY": "fmp",
    "TWELVEDATA_API_KEY": "twelvedata", "FRED_API_KEY": "fred",
    "COINGECKO_API_KEY": "coingecko", "CG_API_KEY": "coingecko",
    "GNEWS_API_KEY": "gnews", "ROBOFLOW_API_KEY": "roboflow",
    "MAPBOX_ACCESS_TOKEN": "mapbox", "MAPBOX_API_KEY": "mapbox",
    "DEEPL_API_KEY": "deepl", "DEEPL_AUTH_KEY": "deepl",
    "BREVO_API_KEY": "brevo", "SENDINBLUE_API_KEY": "brevo",
    "NEBius_API_KEY".upper(): "nebius", "NEBIUS_IAM_TOKEN": "nebius",
    "ASSEMBLYAI_API_KEY": "assemblyai", "DEEPGRAM_API_KEY": "deepgram",
    "CEREBRAS_API_KEY": "cerebras", "VERCEL_AI_API_KEY": "vercel_ai",
    "UPSTAGE_API_KEY": "upstage", "OPENAI_COMPATIBLE_API_KEY": "openai_compatible",
    # billing-capable
    "LEMONSQUEEZY_API_KEY": "lemonsqueezy", "STRIPE_WEBHOOK_SECRET": "stripe_webhook_secret",
    "STRIPE_SECRET_KEY": "stripe_key", "STRIPE_API_KEY": "stripe_key",
    # PAYPAL_CLIENT_SECRET removed 2026-12-14: it pointed at
    # google_oauth_secret, so PayPal secrets queued for a Google check.
    "SHOPIFY_ACCESS_TOKEN": "shopify", "SHOPIFY_API_KEY": "shopify",
    # push / notify
    "PUSHOVER_TOKEN": "pushover_token", "PUSHOVER_API_TOKEN": "pushover_token",
    "NPM_TOKEN": "npm_token",
}

# 2026-12-14 unknown-pile conformance (new vendors): env-name-only types.
# These value shapes (sk_..., 40-alnum, 64-hex, uuid, 56-hex) collide with
# live providers (elevenlabs sk_-48hex, cohere 40-alnum, serpapi 64-hex,
# pinecone uuid), so a bare finder would steal their rows -- the var NAME
# is the only safe signal. Every type below has a validator in validate.py
# (cheap-read ones) or a terminal stub + TERMINAL_TYPES entry (pair/host
# bound ones), so this stays inside the pipeline invariant.
NEW_VENDOR_ENV_TYPES = {
    # --- cheap-read validators in validate.py ---
    "NASA_API_KEY": "nasa_key",
    "ALPHA_VANTAGE_API_KEY": "alphavantage_key",  # terminal: endpoint answers 200 to any key
    "TUSHARE_TOKEN": "tushare_token",
    "REVENUECAT_SECRET_KEY": "revenuecat_secret",
    "BETTERSTACK_API_TOKEN": "betterstack_token",
    "LANGSMITH_API_KEY": "langsmith_key",
    "SNYK_TOKEN": "snyk_token", "NYC_SNYK_TOKEN": "snyk_token",
    "VITE_UNSPLASH_ACCESS_KEY": "unsplash_access_key",
    "UNSPLASH_ACCESS_KEY": "unsplash_access_key",
    "POLLINATIONS_API_KEY": "pollinations_key",
    "NOVITA_API_KEY": "novita_key",
    "POSTMARK_SERVER_TOKEN": "postmark_key",
    "POSTMARK_API_KEY": "postmark_key", "POSTMARK_TOKEN": "postmark_key",
    "SONAR_TOKEN": "sonar",
    "SONARCLOUD_TOKEN": "sonar",
    # --- pair / host-bound terminal types ---
    "BINANCE_API_KEY": "binance_key", "BINANCE_SECRET_KEY": "binance_secret",
    "BINANCE_API_SECRET": "binance_secret",
    "TWITCH_CLIENT_SECRET": "twitch_client_secret",
    "JENKINS_API_TOKEN": "jenkins_token", "JENKINS_TOKEN": "jenkins_token",
    "INFLUXDB_TOKEN": "influxdb_token",
    "QDRANT_API_KEY": "qdrant_key",
    "WEAVIATE_API_KEY": "weaviate_key",
    "UPSTASH_REDIS_REST_TOKEN": "upstash_rest_token",
    "ZILLIZ_API_TOKEN": "zilliz_token", "ZILLIZ_TOKEN": "zilliz_token",
    "MILVUS_API_KEY": "milvus_key",
    "PIPEDREAM_CLIENT_SECRET": "pipedream_client_secret",
    "PIPEDREAM_WEBHOOK_SECRET": "pipedream_webhook_secret",
    "PAYHERE_MERCHANT_SECRET": "payhere_secret",
    "PAYHERE_APP_SECRET": "payhere_secret",
    "OVERLEAF_INVITE_TOKEN_SECRET": "overleaf_secret",
    "DAGSHUB_USER_TOKEN": "dagshub_token",
    "PROXYCHECK_API_KEY": "proxycheck_key",
    "COINDCX_API_KEY": "coindcx_key", "COINDCX_SECRET_KEY": "coindcx_secret",
    "R2_SECRET_ACCESS_KEY": "r2_secret", "R2_ACCESS_KEY_ID": "r2_key_id",
}

ENV_TYPES = {**ENV_TYPES, **MISC_ENV_TYPES, **NEW_VENDOR_ENV_TYPES}


def classify(secret: str) -> str | None:
    for stype, rx, lo, hi in FINDERS:
        if lo <= len(secret) <= hi and rx.fullmatch(secret):
            return stype
    return None


def detect(secret: str) -> str | None:
    """Type of a whole string, tolerant of trailing punctuation."""
    return classify(secret.rstrip(FINDER_STRIP))


def provider_for(secret_type: str) -> str:
    return PROVIDERS.get(secret_type, "generic")


def is_placeholder(secret: str, stype: str = "") -> bool:
    low = secret.lower()
    if any(m in low for m in HARD_PLACEHOLDERS):
        return True
    # A masked value in a finder-shaped string: "sk_liv..._NOT", "sk_liv...i789",
    # "whsec_replace-me". These survive the regex because the regex anchors on
    # the prefix, but the "..." means the tail is documentation, not a key.
    # Checked before the length rules so it is not mistaken for a short key.
    if "..." in secret:
        return True
    # "example" is only a marker as a whole segment — but real DSNs routinely
    # point at db.example.com, so URIs are exempt.
    if not low.startswith(("postgres", "mongodb")) and \
            re.search(r"(?:^|[_\-/:.])examples?(?:[_\-/:.@]|$)", low):
        return True
    body = re.sub(r"[^A-Za-z0-9]", "", secret)
    if len(body) < 12:
        return True
    if len(set(body)) <= 4:
        return True
    # generic assignments often capture the variable NAME, not a value
    if stype == "unknown":
        if re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", secret):
            return True
        if low.startswith(("change-me", "change_me", "changeme", "deploy_", "generate-",
                           "generate_", "your", "example", "placeholder", "dummy", "todo",
                           "sample", "default", "secret_", "api_key", "apikey", "token_",
                           "rapid_", "next_public_", "not-real", "notreal",
                           "process.env.", "config.", "os.environ", "import.", "+", "-",
                           "$", "{{", "<", "(")):
            return True
        if low.startswith("aiza") and len(secret) != 39:
            return True
        if re.fullmatch(r"[A-Za-z_]+", secret) and len(secret) < 40:
            return True
    # Placeholder tails on a LONG key. A real Stripe/Groq/etc key is
    # high-entropy base62; one ending in a literal word is documentation.
    # Requires >=16 chars so the short-body rule above still drops real junk.
    #
    # Deliberately OUTSIDE the stype=='unknown' block: masked docs strings
    # match a finder's prefix and arrive with stype='stripe_key' (or whatever
    # the prefix implies), so the unknown-gate above never saw them and they
    # entered the store as unverified credentials (2026-12-14 audit:
    # "sk_liv..._NOT", "sk_liv...i789", "whsec_replace-me").
    if len(secret) >= 16:
        # word-like tail right after the prefix, e.g. "...-me", "..._NOT"
        if re.fullmatch(r".*[-_](me|not|you|your|here|xxx|test|fake|example|"
                        r"sample|placeholder|changeme|replace|todo|none|null|"
                        r"secret|key|token|abc|1234|qwerty|asdf|foobar|bar|foo)",
                        low):
            return True
    return False


def junk_reason(secret: str) -> str | None:
    """Why an unclassified capture is not a credential, or None if unsure."""
    # Zhipu/BigModel keys are 32 hex chars, a dot, then 16 alnum chars.
    if re.fullmatch(r"[0-9a-f]{32}\.[A-Za-z0-9]{16}", secret):
        return None
    low = secret.lower()
    for p in JUNK_PREFIX:
        if low.startswith(p.lower()):
            return p
    if re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", secret):
        return "variable name"
    if re.fullmatch(r"[A-Za-z_]+", secret) and len(secret) < 40:
        return "bare word"
    if ("***" in secret or "..." in secret) and len(secret) < 40:
        return "masked display"
    if len(secret) <= 64 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+", secret):
        return "code fragment"
    return None


def internal_uri_host(uri: str) -> tuple[bool, str]:
    """Cheap static check: does this DB URI point somewhere only its own
    network can reach? No DNS, so it is safe to call on the ingest path."""
    try:
        host = (urllib.parse.urlsplit(uri).hostname or "").lower()
    except Exception:
        return True, "no-host"
    if not host:
        return True, "no-host"
    if host in INTERNAL_HOSTS or "." not in host:
        return True, host
    return False, host


def pair_aws_group(text: str) -> list[dict]:
    """Every AWS half in one text, paired where the text allows it.

    A key id with no secret is worth nothing, so the pair is resolved at scrape
    time while the file is still in memory: named `AWS_SECRET_ACCESS_KEY` first,
    then a bare 40-char blob sitting within 400 chars of the id. When ids and
    named secrets are the same count they pair by order, which handles the
    common two-key .env without crossing the halves.
    """
    ids = [(m.start(), m.group(0)) for m in AWS_ID_RX.finditer(text)]
    if not ids:
        return []
    named = [m.group(1) for m in AWS_SECRET_RX.finditer(text)]
    tokens = [m.group(1) for m in AWS_TOKEN_RX.finditer(text)]
    out = []
    for i, (pos, key) in enumerate(ids):
        meta = {"access_key_id": key}
        if named:
            meta["secret_access_key"] = named[i] if len(named) == len(ids) else named[0]
            meta["pair"] = "named"
        else:
            window = text[max(0, pos - 400):pos + 400]
            m = BARE40_RX.search(window)
            if m:
                meta["secret_access_key"] = m.group(1)
                meta["pair"] = "adjacent"
        if meta.get("secret_access_key") and tokens:
            meta["session_token"] = tokens[0] if len(tokens) == 1 else tokens[min(i, len(tokens) - 1)]
        out.append(meta)
    return out


def classify_candidate(secret: str, stype: str = "unknown") -> dict:
    """One decision for a freshly scraped value.

    Returns {"secret_type", "junk", "internal", "host"}. A named shape wins, so
    a `tvly-` capture that landed as `unknown` gets its real type here rather
    than waiting for a manual triage pass. Junk only ever applies to values
    that no pattern named.
    """
    out = {"secret_type": stype, "junk": None, "internal": False, "host": ""}
    named = detect(secret)
    if named:
        out["secret_type"] = named
        stype = named
    if stype in ("postgres_uri", "mongo_uri"):
        out["internal"], out["host"] = internal_uri_host(secret)
        return out
    # Publishable keys are not secrets: clerk_publishable (pcsk_) must never
    # enter the unverified pile as if it were a credential awaiting a check.
    if stype == "clerk_publishable":
        out["junk"] = "publishable key, not a secret"
        return out
    if out["secret_type"] in ("unknown", "generic") or not named:
        out["junk"] = junk_reason(secret)
    return out


class Extractor:
    """Dedupe-on-secret collector. Same secret twice → one row."""

    def __init__(self, types: set[str] | None = None, generic: bool = True) -> None:
        self.types = types
        self.generic = generic
        self.seen: set[str] = set()
        self.rows: list[dict] = []

    def feed(self, text: str, source_url: str | None = None) -> int:
        if not text:
            return 0
        added = 0
        env_vals = {}
        for m in GENERIC_RX.finditer(text):
            env_vals[m.group("name").upper()] = m.group("val").rstrip(STRIP)
        aws_meta = pair_aws_group(text) if "AKIA" in text or "ASIA" in text else []
        # Span dedupe: one token must yield ONE row. Without this, different
        # finders claim overlapping substrings of the same token (fragment
        # rows, wrong-type rows — 2026-12-11 audit). Finder order is the
        # priority order; first claim wins the span.
        spans: list[tuple[int, int]] = []

        def _overlaps(s0: int, s1: int) -> bool:
            return any(s0 < e2 and s2 < s1 for s2, e2 in spans)

        for stype, rx, lo, hi in FINDERS:
            if self.types and stype not in self.types:
                continue
            for m in rx.finditer(text):
                secret = m.group(0).rstrip(FINDER_STRIP)
                if not lo <= len(secret) <= hi or secret in self.seen:
                    continue
                if is_placeholder(secret, stype):
                    continue
                s0 = m.start()
                s1 = s0 + len(secret)
                if _overlaps(s0, s1):
                    continue
                spans.append((s0, s1))
                self.seen.add(secret)
                row = {"key": secret, "secret_type": stype,
                       "provider": provider_for(stype),
                       "source_url": source_url}
                other_name, field = GPU_PAIRS.get(stype, ("", ""))
                if other_name and env_vals.get(other_name):
                    row["meta"] = json.dumps({field: env_vals[other_name]})
                    row["notes"] = f"pair={other_name}"
                if stype == "aws_access_key_id" and aws_meta:
                    meta = next((m for m in aws_meta
                                 if m.get("access_key_id") == secret), None)
                    if meta:
                        row["meta"] = json.dumps(meta)
                        row["notes"] = ("aws pair + session token"
                                        if meta.get("session_token")
                                        else f"aws pair ({meta.get('pair')})")
                self.rows.append(row)
                added += 1
        if self.generic:
            for m in GENERIC_RX.finditer(text):
                secret = m.group("val").rstrip(STRIP)
                if secret in self.seen or len(secret) < 12:
                    continue
                known = classify(secret)
                if known and (self.types and known not in self.types):
                    continue
                stype = known or "unknown"
                if not known:
                    stype = ENV_TYPES.get(m.group("name").upper(), stype)
                if is_placeholder(secret, stype):
                    continue
                vs = m.start("val")
                ve = vs + len(secret)
                if _overlaps(vs, ve):
                    continue
                spans.append((vs, ve))
                self.seen.add(secret)
                row = {"key": secret, "secret_type": stype,
                       "provider": provider_for(stype),
                       "source_url": source_url,
                       "notes": f"var={m.group('name')[:40]}"}
                other_name, field = GPU_PAIRS.get(stype, ("", ""))
                if other_name and env_vals.get(other_name):
                    row["meta"] = json.dumps({field: env_vals[other_name]})
                    row["notes"] += f" + pair={other_name}"
                self.rows.append(row)
                added += 1
        return added

    def extend(self, text: str, source_url: str | None = None) -> int:
        return self.feed(text, source_url)
