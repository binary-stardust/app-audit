require('dotenv').config();
const express = require('express');
const path = require('path');
const { GoogleGenerativeAI } = require('@google/generative-ai');

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ── CISA KEV cache (1 hr TTL) ─────────────────────────────────────────────────
let kevCache = { data: null, fetchedAt: 0 };
const KEV_TTL = 60 * 60 * 1000;

async function getCisaKev() {
  if (kevCache.data && Date.now() - kevCache.fetchedAt < KEV_TTL) return kevCache.data;
  try {
    const res = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: AbortSignal.timeout(20000) }
    );
    const data = await res.json();
    kevCache = { data, fetchedAt: Date.now() };
    return data;
  } catch (e) {
    console.error('CISA KEV fetch failed:', e.message);
    return kevCache.data;
  }
}

// ── NVD CVE lookup ────────────────────────────────────────────────────────────
async function getNvdCves(appName, version, nvdApiKey) {
  const query = version ? `${appName} ${version}` : appName;
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=20`;
  const headers = { Accept: 'application/json' };
  if (nvdApiKey) headers['apiKey'] = nvdApiKey;
  try {
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(20000) });
    if (!res.ok) throw new Error(`NVD ${res.status}`);
    return await res.json();
  } catch (e) {
    console.error('NVD fetch failed:', e.message);
    return null;
  }
}

// ── endoflife.date lookup ──────────────────────────────────────────────────────
async function getEndOfLife(appName) {
  const candidates = [
    appName.toLowerCase().replace(/\s+/g, '-').replace(/[^a-z0-9-]/g, ''),
    appName.toLowerCase().split(' ')[0].replace(/[^a-z0-9]/g, ''),
    appName.toLowerCase().replace(/\s+/g, '').replace(/[^a-z0-9]/g, ''),
  ].filter(Boolean);

  for (const slug of [...new Set(candidates)]) {
    try {
      const res = await fetch(`https://endoflife.date/api/${slug}.json`, {
        signal: AbortSignal.timeout(6000)
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data) && data.length > 0) return { product: slug, data };
      }
    } catch {}
  }
  return null;
}

// ── Framework score calculations ──────────────────────────────────────────────
const calcDataSensitivity   = (s1, s2, s3) => 0.70 * s1 + 0.20 * (s2 * 2.5) + 0.10 * (s3 * 1.67);
const calcPrivacyRisk       = (s1, s2) => 0.40 * s1 * 1.25 + 0.60 * s2 * (5 / 3);
const calcAuthRisk          = (s1, s2) => 0.60 * s1 * 1.25 + 0.40 * s2 * (5 / 3);
const calcAccessControlRisk = (s1, s2) => 0.60 * s1 * 1.25 + 0.40 * s2 * (5 / 3);
const round2 = n => Math.round(n * 100) / 100;

function getBand(score) {
  if (score >= 4.25) return 'Critical';
  if (score >= 3.25) return 'High';
  if (score >= 2.25) return 'Moderate';
  return 'Low';
}

// ── Vulnerability data processor ──────────────────────────────────────────────
function processVulnerabilityData(nvdData, kevData, appName) {
  if (!nvdData?.vulnerabilities) {
    return { score: 1, band: 'Low', totalCVEs: 0, maxCvss: 0, kevMatches: [], topCVEs: [], source: 'NVD unavailable' };
  }

  const cves = nvdData.vulnerabilities || [];
  let maxCvss = 0;
  const topCVEs = [];
  const cveIds = new Set();

  for (const v of cves) {
    const cve = v.cve;
    const id = cve.id;
    cveIds.add(id);
    const score =
      cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
      cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
      cve.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore ?? 0;
    if (score > maxCvss) maxCvss = score;
    topCVEs.push({
      id, score,
      severity: cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseSeverity ??
                cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseSeverity ?? 'UNKNOWN',
      description: cve.descriptions?.find(d => d.lang === 'en')?.value?.substring(0, 160) ?? '',
      published: cve.published?.substring(0, 10) ?? ''
    });
  }
  topCVEs.sort((a, b) => b.score - a.score);

  const kevMatches = [];
  if (kevData?.vulnerabilities) {
    const appLower = appName.toLowerCase();
    for (const kev of kevData.vulnerabilities) {
      const prod = (kev.product ?? '').toLowerCase();
      const vendor = (kev.vendorProject ?? '').toLowerCase();
      if ((prod.includes(appLower) || vendor.includes(appLower) || appLower.includes(prod.split(' ')[0])) && prod.length > 2) {
        kevMatches.push({
          cveID: kev.cveID, product: kev.product, vendor: kev.vendorProject,
          name: kev.vulnerabilityName, dateAdded: kev.dateAdded, dueDate: kev.dueDate,
          inNvdResults: cveIds.has(kev.cveID)
        });
      }
    }
  }

  const score = kevMatches.length > 0 ? 5 : maxCvss >= 9.0 ? 4 : maxCvss >= 7.0 ? 3 : maxCvss > 0 ? 2 : 1;
  return {
    score, band: getBand(score),
    totalCVEs: nvdData.totalResults ?? cves.length,
    maxCvss: Math.round(maxCvss * 10) / 10,
    kevMatches: kevMatches.slice(0, 10),
    topCVEs: topCVEs.slice(0, 5),
    source: 'NVD + CISA KEV'
  };
}

// ── Lifecycle data processor ──────────────────────────────────────────────────
function processLifecycleData(eolData, version) {
  if (!eolData) return null;
  const cycles = eolData.data;
  if (!Array.isArray(cycles) || cycles.length === 0) return null;
  let matched = null;
  if (version) {
    const major = version.split('.')[0];
    matched = cycles.find(c => String(c.cycle) === version || String(c.cycle) === major || version.startsWith(String(c.cycle) + '.'));
  }
  if (!matched) matched = cycles[0];
  const eolVal = matched?.eol;
  const isEol = eolVal === true || (typeof eolVal === 'string' && new Date(eolVal) < new Date());
  return {
    product: eolData.product, matchedCycle: matched?.cycle,
    latestRelease: matched?.latest, eol: eolVal, isEol,
    lts: matched?.lts, releaseDate: matched?.releaseDate,
    recentCycles: cycles.slice(0, 5).map(c => ({ cycle: c.cycle, latest: c.latest, eol: c.eol, releaseDate: c.releaseDate }))
  };
}

// ── Framework spec ────────────────────────────────────────────────────────────
const FRAMEWORK_SPEC = `
You are a security analyst scoring software applications against a Risk Assessment Framework.
Return ONLY a valid JSON object — no markdown, no commentary.

CRITERION 1: DATA SENSITIVITY
Rule 1 (scale 1–5, weight 70%):
  5 = Credentials/Secrets/Config (API keys, certs, identity mgmt)
  4 = Business/Operational Data (messages, files, transactions, workflows)
  3 = User-Generated Content (docs, images, video, audio)
  2 = System/Infrastructure/Telemetry (logs, metrics, perf data)
  1 = No Direct Data Handling (libraries, runtimes, background tooling)
Rule 2 (scale 1–2, weight 20%):
  2 = End-User Application (direct human interaction)
  1 = Non-User-Facing Component (background/dependency)
Rule 3 (scale 1–3, weight 10%):
  3 = Multi-purpose / Mixed Content & Secrets platform
  2 = General Business / Productivity / Collaboration
  1 = Infrastructure-only (no direct data storage)

CRITERION 2: PRIVACY RISK
Rule 1 (scale 1–4, weight 40%):
  4 = External Communications & Services
  3 = Likelihood of Personal Data Handling
  2 = User Interaction
  1 = System or Background Operation
Rule 2 (scale 1–3, weight 60%):
  3 = High — extensible/platform/multi-purpose
  2 = Medium — user-facing, likely handles personal data
  1 = Low — non-user-facing, infrastructure level

CRITERION 3: AUTHENTICATION RISK
Rule 1 (scale 1–4, weight 60%):
  4 = External Identity Interaction (federated/token/delegated)
  3 = Authentication Dependency (auth is core function)
  2 = Presence of User Identity (accounts, profiles, sessions)
  1 = Operational Role (system component without identity)
Rule 2 (scale 1–3, weight 40%):
  3 = Context-Dependent (multiple auth models, identity-aware platform)
  2 = Medium (standard auth, common enterprise app)
  1 = Low (no user auth, passive library/runtime)

CRITERION 4: ACCESS CONTROL RISK
Rule 1 (scale 1–4, weight 60%):
  4 = External Identity Interaction (external authorisation)
  3 = Authentication Dependency (authorisation is core)
  2 = Presence of User Identity (privilege/role mapping)
  1 = Operational Role (system-level, implicit permissions)
Rule 2 (scale 1–3, weight 40%):
  3 = Context-Dependent (RBAC/ABAC, multi-tenant, dynamic)
  2 = Medium (standard authorisation, predictable tiers)
  1 = Low (no access controls, background component)

CRITERION 5: VULNERABILITY EXPOSURE (direct 1–5 — use NVD/CISA data provided)
  5 = CISA KEV listed  4 = CVSS ≥9.0  3 = CVSS 7–8.9  2 = CVSS 0.1–6.9  1 = Zero CVEs

CRITERION 6: ENDPOINT RISK (direct 1–5)
  5 = Kernel/SYSTEM level  4 = Network service/daemon  3 = Interactive user-space exe
  2 = Sandboxed runtime  1 = Static library/passive file

CRITERION 7: OPERATIONAL RELIABILITY (direct 1–5 — use lifecycle data provided)
  5 = EOL/abandonware  4 = Legacy/behind  3 = Custom/unvalidated  2 = Stable N-1  1 = Evergreen
`;

// ── Gemini API call ───────────────────────────────────────────────────────────
async function callGemini(appName, version, vendor, nvdSummary, kevSummary, eolSummary, apiKey) {
  const genAI = new GoogleGenerativeAI(apiKey);
  const model = genAI.getGenerativeModel({
    model: process.env.GEMINI_MODEL || 'gemini-2.0-flash',
    generationConfig: { responseMimeType: 'application/json' }
  });

  const appLabel = [appName, vendor ? `by ${vendor}` : '', version ? `v${version}` : ''].filter(Boolean).join(' ');

  const prompt = `${FRAMEWORK_SPEC}

Assess: "${appLabel}"

NVD DATA: ${nvdSummary}
CISA KEV: ${kevSummary}
LIFECYCLE: ${eolSummary}

Return this exact JSON (integer scores, brief reasoning strings):
{
  "appDescription": "one sentence",
  "appVendor": "vendor name",
  "criteria": {
    "dataSensitivity": {
      "rule1": { "score": 1, "category": "name", "reasoning": "reason" },
      "rule2": { "score": 1, "category": "name", "reasoning": "reason" },
      "rule3": { "score": 1, "category": "name", "reasoning": "reason" }
    },
    "privacyRisk": {
      "rule1": { "score": 1, "category": "name", "reasoning": "reason" },
      "rule2": { "score": 1, "category": "name", "reasoning": "reason" }
    },
    "authenticationRisk": {
      "rule1": { "score": 1, "category": "name", "reasoning": "reason" },
      "rule2": { "score": 1, "category": "name", "reasoning": "reason" }
    },
    "accessControlRisk": {
      "rule1": { "score": 1, "category": "name", "reasoning": "reason" },
      "rule2": { "score": 1, "category": "name", "reasoning": "reason" }
    },
    "endpointRisk":           { "score": 1, "category": "level", "reasoning": "reason" },
    "operationalReliability": { "score": 1, "category": "level", "reasoning": "reason referencing lifecycle data" }
  }
}`;

  const result = await model.generateContent(prompt);
  const raw = result.response.text().trim().replace(/^```json\s*/i, '').replace(/```$/, '').trim();
  return JSON.parse(raw);
}

// ── Core assessment (shared by single + batch endpoints) ──────────────────────
async function runSingleAssessment(appName, version, vendor, apiKey, nvdApiKey) {
  const [nvdData, kevData, eolData] = await Promise.all([
    getNvdCves(appName, version, nvdApiKey),
    getCisaKev(),
    getEndOfLife(appName)
  ]);

  const vulnData  = processVulnerabilityData(nvdData, kevData, appName);
  const lifecycle = processLifecycleData(eolData, version);

  const nvdSummary = nvdData
    ? `${nvdData.totalResults ?? 0} CVEs. Top: ${vulnData.topCVEs.map(c => `${c.id}(${c.score})`).join(', ') || 'none'}. MaxCVSS:${vulnData.maxCvss}`
    : 'NVD unavailable';

  const kevSummary = vulnData.kevMatches.length > 0
    ? `ALERT — ${vulnData.kevMatches.length} KEV match(es): ${vulnData.kevMatches.slice(0,3).map(k=>`${k.cveID}(${k.name})`).join('; ')}`
    : 'No KEV matches';

  const eolSummary = lifecycle
    ? `slug:${lifecycle.product} cycle:${lifecycle.matchedCycle} latest:${lifecycle.latestRelease} eol:${lifecycle.eol} isEol:${lifecycle.isEol} lts:${lifecycle.lts}`
    : 'Not on endoflife.date';

  const g = await callGemini(appName, version, vendor, nvdSummary, kevSummary, eolSummary, apiKey);
  const c = g.criteria;

  const dsAgg  = calcDataSensitivity(c.dataSensitivity.rule1.score, c.dataSensitivity.rule2.score, c.dataSensitivity.rule3.score);
  const prAgg  = calcPrivacyRisk(c.privacyRisk.rule1.score, c.privacyRisk.rule2.score);
  const arAgg  = calcAuthRisk(c.authenticationRisk.rule1.score, c.authenticationRisk.rule2.score);
  const acrAgg = calcAccessControlRisk(c.accessControlRisk.rule1.score, c.accessControlRisk.rule2.score);

  return {
    appName: appName.trim(),
    inputVendor: vendor?.trim() || null,
    version: version?.trim() || null,
    appDescription: g.appDescription,
    appVendor: vendor?.trim() || g.appVendor,
    assessedVendor: g.appVendor,
    assessmentDate: new Date().toISOString(),
    criteria: {
      dataSensitivity:      { label: 'Data Sensitivity',      aggregate: round2(dsAgg),  band: getBand(dsAgg),  rules: c.dataSensitivity,      formula: '0.70×S1+0.20×(S2×2.5)+0.10×(S3×1.67)' },
      privacyRisk:          { label: 'Privacy Risk',          aggregate: round2(prAgg),  band: getBand(prAgg),  rules: c.privacyRisk,          formula: '0.40×S1×(5/4)+0.60×S2×(5/3)' },
      authenticationRisk:   { label: 'Authentication Risk',   aggregate: round2(arAgg),  band: getBand(arAgg),  rules: c.authenticationRisk,   formula: '0.60×S1×(5/4)+0.40×S2×(5/3)' },
      accessControlRisk:    { label: 'Access Control Risk',   aggregate: round2(acrAgg), band: getBand(acrAgg), rules: c.accessControlRisk,    formula: '0.60×S1×(5/4)+0.40×S2×(5/3)' },
      vulnerabilityExposure:{ label: 'Vulnerability Exposure', score: vulnData.score,    band: vulnData.band,   totalCVEs: vulnData.totalCVEs, maxCvss: vulnData.maxCvss, kevMatches: vulnData.kevMatches, topCVEs: vulnData.topCVEs, source: vulnData.source },
      endpointRisk:         { label: 'Endpoint Risk',          score: c.endpointRisk.score,          band: getBand(c.endpointRisk.score),          category: c.endpointRisk.category,          reasoning: c.endpointRisk.reasoning },
      operationalReliability:{ label: 'Operational Reliability', score: c.operationalReliability.score, band: getBand(c.operationalReliability.score), category: c.operationalReliability.category, reasoning: c.operationalReliability.reasoning, lifecycleData: lifecycle }
    },
    dataSources: {
      vulnerabilities: nvdData ? 'National Vulnerability Database (NVD) API v2' : 'NVD unavailable',
      exploitedVulnerabilities: kevData ? 'CISA KEV Catalog' : 'Unavailable',
      lifecycle: lifecycle ? `endoflife.date — ${lifecycle.product}` : 'Not found',
      designAnalysis: `${process.env.GEMINI_MODEL || 'gemini-2.0-flash'} (Google)`
    }
  };
}

// ── CSV parser (no external deps) ─────────────────────────────────────────────
function parseCSV(text) {
  const lines = text.replace(/\r/g, '').trim().split('\n');
  if (lines.length < 2) return [];

  // Parse a single CSV line respecting quoted fields
  function splitLine(line) {
    const out = [];
    let cur = '', inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQ && line[i + 1] === '"') { cur += '"'; i++; }
        else inQ = !inQ;
      } else if (ch === ',' && !inQ) {
        out.push(cur.trim()); cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  }

  const rawHeaders = splitLine(lines[0]);
  const headers = rawHeaders.map(h => h.toLowerCase().replace(/[^a-z0-9]/g, ''));

  const colIndex = (aliases) => {
    for (const alias of aliases) {
      const i = headers.indexOf(alias);
      if (i !== -1) return i;
    }
    return -1;
  };

  const nameCol    = colIndex(['name','appname','application','app','productname','product','software']);
  const vendorCol  = colIndex(['vendor','publisher','developer','company','manufacturer']);
  const versionCol = colIndex(['version','ver','appversion','softwareversion','release']);

  if (nameCol === -1) return [];

  return lines.slice(1)
    .map(line => {
      const vals = splitLine(line);
      const name    = (vals[nameCol]    ?? '').trim();
      const vendor  = vendorCol  >= 0 ? (vals[vendorCol]  ?? '').trim() : '';
      const version = versionCol >= 0 ? (vals[versionCol] ?? '').trim() : '';
      return { name, vendor, version };
    })
    .filter(r => r.name);
}

// ── Single assessment endpoint ────────────────────────────────────────────────
app.post('/api/assess', async (req, res) => {
  const { appName, version, vendor, geminiApiKey, nvdApiKey } = req.body;
  if (!appName?.trim()) return res.status(400).json({ error: 'appName is required' });
  const apiKey = geminiApiKey?.trim() || process.env.GEMINI_API_KEY;
  if (!apiKey) return res.status(400).json({ error: 'Gemini API key required' });
  try {
    res.json(await runSingleAssessment(appName, version, vendor, apiKey, nvdApiKey?.trim() || process.env.NVD_API_KEY || ''));
  } catch (err) {
    console.error('Assessment error:', err);
    res.status(500).json({ error: err.message ?? 'Assessment failed' });
  }
});

// ── Batch assessment endpoint (SSE) ──────────────────────────────────────────
app.post('/api/assess-batch', async (req, res) => {
  const { csv, geminiApiKey, nvdApiKey } = req.body;
  if (!csv?.trim()) return res.status(400).json({ error: 'csv field is required' });

  const apiKey = geminiApiKey?.trim() || process.env.GEMINI_API_KEY;
  if (!apiKey) return res.status(400).json({ error: 'Gemini API key required' });

  const apps = parseCSV(csv);
  if (apps.length === 0) return res.status(400).json({ error: 'No valid rows found. CSV must have a "name" column.' });

  const nvdKey = nvdApiKey?.trim() || process.env.NVD_API_KEY || '';

  res.setHeader('Content-Type',  'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection',    'keep-alive');
  res.flushHeaders();

  const send = (obj) => res.write(`data: ${JSON.stringify(obj)}\n\n`);

  send({ type: 'start', total: apps.length });

  for (let i = 0; i < apps.length; i++) {
    const { name, vendor, version } = apps[i];
    send({ type: 'progress', current: i + 1, total: apps.length, appName: name });

    try {
      const result = await runSingleAssessment(name, version, vendor, apiKey, nvdKey);
      send({ type: 'result', index: i, data: result });
    } catch (e) {
      console.error(`Batch error [${name}]:`, e.message);
      send({ type: 'error', index: i, appName: name, inputVendor: vendor, version, error: e.message });
    }

    // Respect Gemini free-tier rate limits (3 s gap between requests)
    if (i < apps.length - 1) await new Promise(r => setTimeout(r, 3000));
  }

  send({ type: 'done', total: apps.length });
  res.end();
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`\n  App Audit → http://localhost:${PORT}\n`));
