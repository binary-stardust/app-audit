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
    console.log(`[KEV] Loaded ${data.vulnerabilities?.length} entries`);
    return data;
  } catch (e) {
    console.error('[KEV] Fetch failed:', e.message);
    return kevCache.data;
  }
}

// ── NVD: Step 1 — find the canonical CPE name for the product ─────────────────
// Using the CPE dictionary gives us a precise product identifier that eliminates
// CVEs that merely *mention* the app name in their description text.
async function findCpeName(appName, vendor, nvdApiKey) {
  const query = vendor ? `${vendor} ${appName}` : appName;
  const url = `https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=10`;
  const headers = { Accept: 'application/json' };
  if (nvdApiKey) headers['apiKey'] = nvdApiKey;
  try {
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(12000) });
    if (!res.ok) return null;
    const data = await res.json();
    const products = data.products || [];
    if (products.length === 0) return null;

    // Pick the best match: prefer CPE whose title contains the exact app name
    const appLower = appName.toLowerCase();
    const ranked = products
      .map(p => {
        const title = (p.cpe?.titles?.find(t => t.lang === 'en')?.title || '').toLowerCase();
        const name  = (p.cpe?.cpeName || '').toLowerCase();
        const score = (title.includes(appLower) ? 2 : 0) + (name.includes(appLower.replace(/\s+/g,'_')) ? 1 : 0);
        return { cpeName: p.cpe?.cpeName, title, score };
      })
      .filter(p => p.cpeName && p.score > 0)
      .sort((a, b) => b.score - a.score);

    const best = ranked[0]?.cpeName ?? null;
    if (best) console.log(`[NVD] CPE found: ${best}`);
    return best;
  } catch (e) {
    console.error('[NVD] CPE lookup failed:', e.message);
    return null;
  }
}

// ── NVD: Step 2 — fetch CVEs, CPE-first then keyword fallback ─────────────────
async function getNvdCves(appName, version, vendor, nvdApiKey) {
  const headers = { Accept: 'application/json' };
  if (nvdApiKey) headers['apiKey'] = nvdApiKey;

  // Try CPE-based lookup first (accurate — only real CVEs for this product)
  const cpeName = await findCpeName(appName, vendor, nvdApiKey);
  if (cpeName) {
    try {
      const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(cpeName)}&resultsPerPage=20`;
      const res = await fetch(url, { headers, signal: AbortSignal.timeout(20000) });
      if (res.ok) {
        const data = await res.json();
        if ((data.totalResults ?? 0) > 0) {
          console.log(`[NVD] CPE query returned ${data.totalResults} CVEs`);
          return { ...data, _method: 'cpe', _cpeName: cpeName };
        }
      }
    } catch (e) { console.error('[NVD] CPE CVE fetch failed:', e.message); }
  }

  // Fallback: keyword search (less precise)
  console.log('[NVD] Falling back to keyword search');
  const query = version ? `${appName} ${version}` : appName;
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=20`;
  try {
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(20000) });
    if (!res.ok) throw new Error(`NVD ${res.status}`);
    const data = await res.json();
    console.log(`[NVD] Keyword query returned ${data.totalResults} CVEs`);
    return { ...data, _method: 'keyword' };
  } catch (e) {
    console.error('[NVD] Keyword fetch failed:', e.message);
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
      const res = await fetch(`https://endoflife.date/api/${slug}.json`, { signal: AbortSignal.timeout(6000) });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data) && data.length > 0) {
          console.log(`[EOL] Found lifecycle data for slug: ${slug}`);
          return { product: slug, data };
        }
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
// ACCURACY FIX: KEV matching is now done by CVE ID cross-reference, NOT by
// loose app-name string matching.  A KEV entry is only flagged if its CVE ID
// appears in the NVD results for this specific product.
function processVulnerabilityData(nvdData, kevData) {
  const method = nvdData?._method ?? 'unknown';

  if (!nvdData?.vulnerabilities) {
    return { score: 1, band: 'Low', totalCVEs: 0, maxCvss: 0, kevMatches: [], topCVEs: [], method, source: 'NVD unavailable' };
  }

  const cves = nvdData.vulnerabilities || [];
  let maxCvss = 0;
  const topCVEs = [];
  const cveIds = new Set();   // ← CVE IDs confirmed for THIS product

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
      published: cve.published?.substring(0, 10) ?? '',
      lastModified: cve.lastModified?.substring(0, 10) ?? ''
    });
  }
  topCVEs.sort((a, b) => b.score - a.score);

  // ── ACCURACY FIX: only flag KEV if the exact CVE ID is in NVD results ──────
  const kevMatches = [];
  if (kevData?.vulnerabilities && cveIds.size > 0) {
    for (const kev of kevData.vulnerabilities) {
      if (cveIds.has(kev.cveID)) {
        kevMatches.push({
          cveID: kev.cveID,
          product: kev.product,
          vendor: kev.vendorProject,
          name: kev.vulnerabilityName,
          dateAdded: kev.dateAdded,
          dueDate: kev.dueDate,
          inNvdResults: true  // always true now
        });
      }
    }
  }

  const score = kevMatches.length > 0 ? 5 : maxCvss >= 9.0 ? 4 : maxCvss >= 7.0 ? 3 : maxCvss > 0 ? 2 : 1;
  console.log(`[VULN] Score ${score} | ${cves.length} CVEs | MaxCVSS ${maxCvss} | ${kevMatches.length} KEV matches | method: ${method}`);

  return {
    score, band: getBand(score),
    totalCVEs: nvdData.totalResults ?? cves.length,
    maxCvss: Math.round(maxCvss * 10) / 10,
    kevMatches: kevMatches.slice(0, 10),
    topCVEs: topCVEs.slice(0, 5),
    method,
    cpeName: nvdData._cpeName ?? null,
    source: method === 'cpe'
      ? `NVD (CPE-matched: ${nvdData._cpeName}) + CISA KEV`
      : 'NVD (keyword search) + CISA KEV'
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

// ── Step 1: Research the app using Gemini + Google Search grounding ───────────
// This gives the scoring step verified, up-to-date facts about the application,
// avoiding stale training-data assumptions.
async function researchApp(appName, version, vendor, apiKey) {
  const genAI = new GoogleGenerativeAI(apiKey);
  const model = genAI.getGenerativeModel({
    model: process.env.GEMINI_MODEL || 'gemini-2.0-flash',
    tools: [{ googleSearch: {} }]   // grounding: model can search the web live
  });

  const label = [appName, vendor && `by ${vendor}`, version && `v${version}`].filter(Boolean).join(' ');
  const prompt = `Look up the software application "${label}" and provide a concise, factual research summary covering:
1. What it is and what it does (primary purpose)
2. Developer/vendor name
3. Current stable version and approximate release date
4. Support lifecycle status: is it actively maintained, deprecated, or end-of-life?
5. Target users (enterprise, developers, general consumers, etc.)
6. Architecture: is it a user-facing app, background service, library, or platform?
7. Any confirmed security advisories or CVEs from the last 12 months (cite CVE IDs if known)

Be factual and concise (under 250 words). If you cannot find confirmed information, say so explicitly rather than guessing.`;

  try {
    const result = await model.generateContent(prompt);
    const text = result.response.text();
    console.log(`[RESEARCH] Got ${text.length} chars of grounded context for "${appName}"`);
    return text;
  } catch (e) {
    console.error('[RESEARCH] Grounding call failed:', e.message);
    return null; // graceful degradation — scoring will proceed without it
  }
}

// ── Step 2: Score all criteria using research context + hard data ─────────────
async function callGemini(appName, version, vendor, nvdSummary, kevSummary, eolSummary, researchContext, apiKey) {
  const genAI = new GoogleGenerativeAI(apiKey);
  const model = genAI.getGenerativeModel({
    model: process.env.GEMINI_MODEL || 'gemini-2.0-flash',
    generationConfig: { responseMimeType: 'application/json' }
  });

  const appLabel = [appName, vendor && `by ${vendor}`, version && `v${version}`].filter(Boolean).join(' ');

  const researchSection = researchContext
    ? `\nWEB RESEARCH (verified live search results — treat as authoritative):\n${researchContext}\n`
    : '\n(No live research available — use best available knowledge)\n';

  const prompt = `${FRAMEWORK_SPEC}
${researchSection}
NVD VULNERABILITY DATA (CVE-ID cross-referenced): ${nvdSummary}
CISA KEV MATCHES (confirmed CVE IDs only): ${kevSummary}
LIFECYCLE / EOL DATA (endoflife.date): ${eolSummary}

Using ALL the above data, assess: "${appLabel}"

IMPORTANT ACCURACY RULES:
- Use the web research section as your primary source for app facts (it is current)
- Base Operational Reliability score on both the lifecycle data AND web research
- Do NOT guess or assume — if something is uncertain, score conservatively
- Vendor name must match the web research findings

Return this exact JSON (integer scores, brief reasoning strings):
{
  "appDescription": "one accurate sentence describing what the app is and does",
  "appVendor": "vendor name from research",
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
    "operationalReliability": { "score": 1, "category": "level", "reasoning": "reason citing lifecycle data and research" }
  }
}`;

  const result = await model.generateContent(prompt);
  const raw = result.response.text().trim().replace(/^```json\s*/i, '').replace(/```$/, '').trim();
  return JSON.parse(raw);
}

// ── Core assessment (single + batch) ─────────────────────────────────────────
async function runSingleAssessment(appName, version, vendor, apiKey, nvdApiKey) {
  // Parallel: NVD (with CPE lookup), KEV, EOL, and Gemini web research
  const [nvdData, kevData, eolData, researchContext] = await Promise.all([
    getNvdCves(appName, version, vendor, nvdApiKey),
    getCisaKev(),
    getEndOfLife(appName),
    researchApp(appName, version, vendor, apiKey)
  ]);

  const vulnData  = processVulnerabilityData(nvdData, kevData);
  const lifecycle = processLifecycleData(eolData, version);

  // Summaries fed to Gemini
  const nvdSummary = nvdData
    ? `Method: ${nvdData._method ?? 'unknown'}. ${nvdData.totalResults ?? 0} CVEs. ` +
      `Top: ${vulnData.topCVEs.map(c => `${c.id}(CVSS ${c.score}, published ${c.published})`).join(', ') || 'none'}. Max CVSS: ${vulnData.maxCvss}.`
    : 'NVD unavailable';

  const kevSummary = vulnData.kevMatches.length > 0
    ? `CONFIRMED KEV MATCHES (by CVE ID): ${vulnData.kevMatches.map(k => `${k.cveID} — ${k.name} (added ${k.dateAdded})`).join('; ')}`
    : 'No confirmed KEV matches (CVE-ID cross-reference found zero overlaps)';

  const eolSummary = lifecycle
    ? `Product: ${lifecycle.product}. Cycle: ${lifecycle.matchedCycle}. Latest: ${lifecycle.latestRelease}. EOL: ${lifecycle.eol}. IsEOL: ${lifecycle.isEol}. LTS: ${lifecycle.lts}.`
    : 'Not found on endoflife.date';

  const g = await callGemini(appName, version, vendor, nvdSummary, kevSummary, eolSummary, researchContext, apiKey);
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
      dataSensitivity:      { label: 'Data Sensitivity',       aggregate: round2(dsAgg),  band: getBand(dsAgg),  rules: c.dataSensitivity,      formula: '0.70×S1+0.20×(S2×2.5)+0.10×(S3×1.67)' },
      privacyRisk:          { label: 'Privacy Risk',           aggregate: round2(prAgg),  band: getBand(prAgg),  rules: c.privacyRisk,          formula: '0.40×S1×(5/4)+0.60×S2×(5/3)' },
      authenticationRisk:   { label: 'Authentication Risk',    aggregate: round2(arAgg),  band: getBand(arAgg),  rules: c.authenticationRisk,   formula: '0.60×S1×(5/4)+0.40×S2×(5/3)' },
      accessControlRisk:    { label: 'Access Control Risk',    aggregate: round2(acrAgg), band: getBand(acrAgg), rules: c.accessControlRisk,    formula: '0.60×S1×(5/4)+0.40×S2×(5/3)' },
      vulnerabilityExposure:{ label: 'Vulnerability Exposure',  score: vulnData.score,    band: vulnData.band,   totalCVEs: vulnData.totalCVEs, maxCvss: vulnData.maxCvss, kevMatches: vulnData.kevMatches, topCVEs: vulnData.topCVEs, method: vulnData.method, cpeName: vulnData.cpeName, source: vulnData.source },
      endpointRisk:         { label: 'Endpoint Risk',           score: c.endpointRisk.score,           band: getBand(c.endpointRisk.score),           category: c.endpointRisk.category,           reasoning: c.endpointRisk.reasoning },
      operationalReliability:{ label: 'Operational Reliability', score: c.operationalReliability.score, band: getBand(c.operationalReliability.score), category: c.operationalReliability.category, reasoning: c.operationalReliability.reasoning, lifecycleData: lifecycle }
    },
    dataSources: {
      vulnerabilities: nvdData ? `NVD API v2 (${nvdData._method === 'cpe' ? `CPE: ${nvdData._cpeName}` : 'keyword search'})` : 'NVD unavailable',
      exploitedVulnerabilities: kevData ? 'CISA KEV Catalog (CVE-ID cross-reference)' : 'Unavailable',
      lifecycle: lifecycle ? `endoflife.date — ${lifecycle.product}` : 'Not found on endoflife.date',
      designAnalysis: `${process.env.GEMINI_MODEL || 'gemini-2.0-flash'} (Google)`,
      webResearch: researchContext ? `${process.env.GEMINI_MODEL || 'gemini-2.0-flash'} + Google Search grounding (live)` : 'Not available (grounding failed)'
    }
  };
}

// ── CSV parser ────────────────────────────────────────────────────────────────
function parseCSV(text) {
  const lines = text.replace(/\r/g, '').trim().split('\n');
  if (lines.length < 2) return [];

  function splitLine(line) {
    const out = []; let cur = '', inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') { if (inQ && line[i+1] === '"') { cur += '"'; i++; } else inQ = !inQ; }
      else if (ch === ',' && !inQ) { out.push(cur.trim()); cur = ''; }
      else cur += ch;
    }
    out.push(cur.trim()); return out;
  }

  const headers = splitLine(lines[0]).map(h => h.toLowerCase().replace(/[^a-z0-9]/g,''));
  const col = (aliases) => aliases.reduce((f,a) => f >= 0 ? f : headers.indexOf(a), -1);
  const nameCol    = col(['name','appname','application','app','productname','product','software']);
  const vendorCol  = col(['vendor','publisher','developer','company','manufacturer']);
  const versionCol = col(['version','ver','appversion','softwareversion','release']);
  if (nameCol === -1) return [];

  return lines.slice(1)
    .map(line => {
      const v = splitLine(line);
      return {
        name:    (v[nameCol]    ?? '').trim(),
        vendor:  vendorCol  >= 0 ? (v[vendorCol]  ?? '').trim() : '',
        version: versionCol >= 0 ? (v[versionCol] ?? '').trim() : ''
      };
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
    if (i < apps.length - 1) await new Promise(r => setTimeout(r, 4000)); // rate-limit buffer
  }

  send({ type: 'done', total: apps.length });
  res.end();
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`\n  App Audit → http://localhost:${PORT}\n`));
