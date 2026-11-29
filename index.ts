import fs from 'node:fs';
import path from 'node:path';
import { Agent, ProxyAgent, request } from 'urllib';

const HTTP_PROXY = process.env.HTTP_PROXY;

const RULE_SET = [
  // geo-lite
  {
    "type": "remote",
    "src": "geoip_private",
    "name": "geo_private",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geoip/private.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_private",
    "name": "geo_private",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/private.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geoip_cn",
    "name": "geo_cn",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geoip/cn.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_cn",
    "name": "geo_cn",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/cn.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geoip_apple",
    "name": "geo_apple",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geoip/apple.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_apple",
    "name": "geo_apple",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/apple.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_github",
    "name": "geo_github",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/github.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_youtube",
    "name": "geo_youtube",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/youtube.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geoip_netflix",
    "name": "geo_netflix",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geoip/netflix.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_netflix",
    "name": "geo_netflix",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/netflix.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geoip_telegram",
    "name": "geo_telegram",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geoip/telegram.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_telegram",
    "name": "geo_telegram",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/telegram.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geoip_twitter",
    "name": "geo_twitter",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geoip/twitter.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_twitter",
    "name": "geo_twitter",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/twitter.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geoip_cloudflare",
    "name": "geo_cloudflare",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geoip/cloudflare.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_cloudflare",
    "name": "geo_cloudflare",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/cloudflare.json",
    "download_detour": "auto-out"
  },
  // geo
  {
    "type": "remote",
    "src": "geosite_binance",
    "name": "geo_binance",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo/geosite/binance.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_bybit",
    "name": "geo_bybit",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo/geosite/bybit.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_longbridge",
    "name": "geo_longbridge",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo/geosite/longbridge.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_futu",
    "name": "geo_futu",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo/geosite/futu.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_ibkr",
    "name": "geo_ibkr",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo/geosite/ibkr.json",
    "download_detour": "auto-out"
  },
  {
    "type": "remote",
    "src": "geosite_openai",
    "name": "geo_openai",
    "format": "source",
    "url": "https://github.com/MetaCubeX/meta-rules-dat/raw/sing/geo-lite/geosite/openai.json",
    "download_detour": "auto-out"
  },  
];

const RULE_TYPE_MAP = {
  'ip_cidr': 'ip-cidr',
  'domain': 'host',
  // 'domain_regex': 'host-wildcard',
  'domain_suffix': 'host-suffix',
  'domain_keyword': 'host-keyword',
};

const ruleTypes = new Set();

// Always pass an explicit dispatcher: urllib without one falls back to Node's
// built-in undici global dispatcher, which rejects urllib's maxRedirections
// option ("use the redirect interceptor"). A urllib Agent supports it.
const dispatcher = HTTP_PROXY ? new ProxyAgent(HTTP_PROXY) : new Agent();

const clearRuleDir = (dir: string) => {
  const fileDir = path.resolve(import.meta.dirname, dir);

  if (fs.existsSync(fileDir)) {
    const files = fs.readdirSync(fileDir);
    files.forEach(file => {
      if (file.endsWith('.json') || file.endsWith('.list')) {
        fs.unlinkSync(path.join(fileDir, file));
      }
    });
  }
};

const writeRule = (dir: string, name: string, data: string) => {
  const fileDir = path.resolve(import.meta.dirname, dir);
  const filePath = path.join(fileDir, name);

  if (!fs.existsSync(fileDir)) {
    fs.mkdirSync(fileDir, { recursive: true });
  }

  fs.appendFileSync(filePath, data);
};

const parseRule = (name: string, type: string, rules: string | string[]) => {
  if (!rules) {
    return [];
  }

  const ruleList = Array.isArray(rules) ? rules : [rules];
  return ruleList.map(rule => {
    let _type = type;
    // ipv6
    if (type === 'ip-cidr' && rule.includes(':')) {
      _type = 'ip6-cidr';
    }

    return `${_type}, ${rule}, ${name}`;
  });
};

const requestWithRetry = async (url: string, retries = 3) => {
  let lastError: unknown;

  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      return await request(url, {
        followRedirect: true,
        dispatcher,
        timeout: 30000,
        dataType: 'json',
      });
    } catch (error) {
      lastError = error;
      console.log(`Request failed (attempt ${attempt}/${retries}) ${url}: ${error}`);
      if (attempt < retries) {
        await new Promise(resolve => setTimeout(resolve, 2000 * attempt));
      }
    }
  }

  throw lastError;
};

const transformRuleSet = async (src: string, name: string, url: string) => {
  // download singbox rules
  const { data } = await requestWithRetry(url);

  // transform rules
  const { version, rules } = data;

  if (version !== 2) {
    throw new Error(`Unsupported rule set version: ${version}`);
  }

  const newRules: string[] = [];

  rules.map((item: any) => {
    Object.keys(item).forEach((key) => {
      if (!ruleTypes.has(key)) {
        ruleTypes.add(key);
      }
    });

    // warn about rule types QX can't express (e.g. domain_regex)
    Object.keys(item).forEach((key) => {
      if (!RULE_TYPE_MAP[key as keyof typeof RULE_TYPE_MAP]) {
        const skipped = Array.isArray(item[key]) ? item[key] : [item[key]];
        skipped.forEach((rule: string) => {
          console.warn(`Warning: skipped unsupported rule type "${key}" in ${src}: ${rule}`);
        });
      }
    });

    Object.entries(RULE_TYPE_MAP).map(([sourceType, targetType]) => {
      if (!item[sourceType]) {
        return;
      }
      const foramtedRule = parseRule(name, targetType, item[sourceType]);
      newRules.push(...foramtedRule);
    });
  });

  console.log(`Transformed ${src} rules:`, newRules.length);

  return {
    singbox: { file: `${src}.json`, data: JSON.stringify(data, null, 2) },
    qx: { file: `${name}.list`, data: newRules.join('\n') + '\n' },
  };
};

const main = async () => {
  const ruleSetList = RULE_SET.filter((item) => item.type === 'remote')

  // download and transform rules (keep old files until everything succeeds)
  const failures: string[] = [];
  const results = await Promise.all(
    ruleSetList.map(
      async (ruleSet) => {
        const { url, src, name } = ruleSet;

        if (!url) {
          console.log(`URL is empty, skip download`);
          return;
        }

        try {
          console.log('Downloading', src, url);
          return await transformRuleSet(src, name, url);
        } catch (error) {
          failures.push(src);
          console.log(`Error downloading ${src}: ${error}`);
        }
      }
    )
  );

  console.log('rule types', ruleTypes.values());

  if (failures.length > 0) {
    console.error(`Failed to download ${failures.length} rule set(s): ${failures.join(', ')}. Old rules kept.`);
    process.exit(1);
  }

  // all downloads succeeded, replace old rules
  clearRuleDir('rules-singbox');
  clearRuleDir('rules-qx');

  results.forEach((result) => {
    if (!result) {
      return;
    }
    writeRule('rules-singbox', result.singbox.file, result.singbox.data);
    writeRule('rules-qx', result.qx.file, result.qx.data);
  });
}

main();
