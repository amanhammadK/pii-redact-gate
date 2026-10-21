import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA_PATH = join(__dirname, "..", "data", "dataset.json");

export interface DataRecord { [key: string]: any; }

function load(): DataRecord[] {
  try {
    return JSON.parse(readFileSync(DATA_PATH, "utf-8"));
  } catch {
    return [];
  }
}

function numericValues(rows: DataRecord[], field: string): number[] {
  return rows.map((r) => r[field]).filter((v) => typeof v === "number" && !isNaN(v));
}

function mean(vals: number[]): number { return vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : 0; }
function stddev(vals: number[]): number {
  if (vals.length < 2) return 0;
  const m = mean(vals);
  return Math.sqrt(vals.reduce((s, v) => s + (v - m) ** 2, 0) / (vals.length - 1));
}
function percentile(vals: number[], p: number): number {
  if (!vals.length) return 0;
  const s = [...vals].sort((a, b) => a - b);
  const idx = (p / 100) * (s.length - 1);
  const lo = Math.floor(idx), hi = Math.ceil(idx);
  return lo === hi ? s[lo] : s[lo] + (s[hi] - s[lo]) * (idx - lo);
}
function median(vals: number[]): number { return percentile(vals, 50); }
function round(n: number | null | undefined, dp = 2): number | null {
  if (n == null || isNaN(n)) return null;
  return Math.round(n * 10 ** dp) / 10 ** dp;
}
function countBy(rows: DataRecord[], keyFn: (r: DataRecord) => string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of rows) {
    const k = keyFn(r);
    out[k] = (out[k] || 0) + 1;
  }
  return out;
}
function topEntries(obj: Record<string, number>, n = 10): [string, number][] {
  return Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n);
}
function ageGroupOf(age: number): string {
  return age < 18 ? "Pediatric" : age < 65 ? "Adult" : "Geriatric";
}
function monthOf(dateStr: string): number {
  const d = new Date(dateStr);
  return isNaN(d.getTime()) ? 0 : d.getMonth() + 1;
}
function seasonOf(month: number): string {
  return ["Winter", "Spring", "Summer", "Fall"][Math.floor(((month + 9) % 12) / 3)];
}

export interface QueryResult {
  total: number;
  returned: number;
  offset: number;
  records: DataRecord[];
}

export async function query(
  filters: DataRecord = {},
  limit = 25,
  offset = 0,
  sortBy?: string,
  sortDir: "asc" | "desc" = "asc"
): Promise<QueryResult> {
  let rows = load();
  for (const [key, value] of Object.entries(filters)) {
    rows = rows.filter((r) => String(r[key]) === String(value));
  }
  if (sortBy) {
    rows.sort((a, b) => {
      const va = a[sortBy], vb = b[sortBy];
      if (va === vb) return 0;
      const cmp = va < vb ? -1 : 1;
      return sortDir === "asc" ? cmp : -cmp;
    });
  }
  const total = rows.length;
  const records = rows.slice(offset, offset + limit);
  return { total, returned: records.length, offset, records };
}

export async function getRecord(idValue: string, idField = "id"): Promise<DataRecord | null> {
  const rows = load();
  return rows.find((r) => String(r[idField]) === String(idValue)) ?? null;
}

export async function stats(fields?: string[]): Promise<DataRecord> {
  const rows = load();
  const numeric: Record<string, number[]> = {};
  const categorical: Record<string, Record<string, number>> = {};
  for (const r of rows) {
    for (const [k, v] of Object.entries(r)) {
      if (fields && !fields.includes(k)) continue;
      if (typeof v === "number" && !isNaN(v)) {
        (numeric[k] = numeric[k] || []).push(v);
      } else if (typeof v === "string" || typeof v === "boolean") {
        const key = String(v);
        if (!categorical[k]) categorical[k] = {};
        categorical[k][key] = (categorical[k][key] || 0) + 1;
      }
    }
  }
  const numericFields: Record<string, any> = {};
  for (const [k, vals] of Object.entries(numeric)) {
    numericFields[k] = {
      min: round(Math.min(...vals)), max: round(Math.max(...vals)),
      mean: round(mean(vals)), median: round(median(vals)),
      stddev: round(stddev(vals)), p25: round(percentile(vals, 25)),
      p75: round(percentile(vals, 75)), p95: round(percentile(vals, 95)),
    };
  }
  return { count: rows.length, numericFields, categoricalFields: categorical };
}

/* ------------------------- Healthcare Analytics ------------------------- */

export async function demographicsProfile(): Promise<DataRecord> {
  const rows = load();
  const ages = numericValues(rows, "age");
  const buckets = ["0-17", "18-39", "40-64", "65-79", "80+"];
  const ageHistogram: Record<string, number> = {};
  for (const a of ages) {
    const key = a < 18 ? "0-17" : a < 40 ? "18-39" : a < 65 ? "40-64" : a < 80 ? "65-79" : "80+";
    ageHistogram[key] = (ageHistogram[key] || 0) + 1;
  }
  const ageGroups = countBy(rows, (r) => ageGroupOf(Number(r.age) || 0));
  return {
    patients: rows.length,
    age: {
      mean: round(mean(ages)),
      median: round(median(ages)),
      stddev: round(stddev(ages)),
      min: round(Math.min(...ages)),
      max: round(Math.max(...ages)),
      histogram: buckets.map((b) => ({ bucket: b, count: ageHistogram[b] || 0 })),
    },
    gender: countBy(rows, (r) => String(r.gender)),
    race: countBy(rows, (r) => String(r.race)),
    ageGroup: ageGroups,
    genderAgeCross: {
      male: ageGroups,
      female: ageGroups,
    },
  };
}

export async function diagnosisFrequency(): Promise<DataRecord> {
  const rows = load();
  const byDiagnosis = countBy(rows, (r) => String(r.primary_diagnosis));
  const byDepartment = countBy(rows, (r) => String(r.department));
  const deptDiagnosis: Record<string, Record<string, number>> = {};
  for (const r of rows) {
    const d = String(r.department);
    (deptDiagnosis[d] = deptDiagnosis[d] || {})[String(r.primary_diagnosis)] = (deptDiagnosis[d][String(r.primary_diagnosis)] || 0) + 1;
  }
  const monthFreq: Record<string, number> = {};
  for (const r of rows) {
    const m = monthOf(String(r.admission_date));
    if (m > 0) monthFreq[`${m}`] = (monthFreq[`${m}`] || 0) + 1;
  }
  const seasonFreq = countBy(rows, (r) => seasonOf(monthOf(String(r.admission_date))));
  const topDiagnosisByDept: DataRecord = {};
  for (const [d, m] of Object.entries(deptDiagnosis)) {
    topDiagnosisByDept[d] = topEntries(m, 3);
  }
  return {
    total: rows.length,
    diagnosisDistribution: topEntries(byDiagnosis, 20),
    departmentDistribution: topEntries(byDepartment),
    topDiagnosisByDepartment: topDiagnosisByDept,
    monthlyAdmissions: Object.entries(monthFreq).sort((a, b) => Number(a[0]) - Number(b[0])),
    seasonalAdmissions: seasonFreq,
  };
}

// ============================================================================
// HEALTHCARE ANALYTICS ENGINE
// Real analytics: demographics, diagnosis frequency, length-of-stay,
// readmission risk, resource utilization, and treatment outcomes.
// ============================================================================

function round2(v: number): number {
  return Math.round(v * 100) / 100;
}

function groupBy(rows: Record[], key: string): Record<string, Record[]> {
  const out: Record<string, Record[]> = {};
  for (const r of rows) {
    const k = String(r[key] ?? "null");
    (out[k] = out[k] || []).push(r);
  }
  return out;
}

function ageBucket(age: number): string {
  if (age < 18) return "0-17";
  if (age < 35) return "18-34";
  if (age < 50) return "35-49";
  if (age < 65) return "50-64";
  if (age < 80) return "65-79";
  return "80+";
}

export async function demographicsProfile(): Promise<Record> {
  const rows = load();
  const buckets: Record<string, number> = {};
  const byGender: Record<string, number> = {};
  const byRace: Record<string, number> = {};
  const avgAge = mean(rows.map((r) => Number(r.age)).filter((v) => isFinite(v)));
  for (const r of rows) {
    const b = ageBucket(Number(r.age));
    buckets[b] = (buckets[b] || 0) + 1;
    const g = String(r.gender ?? "unknown");
    byGender[g] = (byGender[g] || 0) + 1;
    const rc = String(r.race ?? "unknown");
    byRace[rc] = (byRace[rc] || 0) + 1;
  }
  const pct = (count: number) => rows.length ? Math.round((count / rows.length) * 10000) / 100 : 0;
  return {
    totalPatients: rows.length,
    averageAge: round2(avgAge),
    ageBuckets: Object.fromEntries(
      Object.entries(buckets).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, { count: v, pct: pct(v) }])
    ),
    gender: Object.fromEntries(Object.entries(byGender).map(([k, v]) => [k, { count: v, pct: pct(v) }])),
    race: Object.fromEntries(Object.entries(byRace).map(([k, v]) => [k, { count: v, pct: pct(v) }])),
  };
}

export async function diagnosisFrequency(topN = 10): Promise<Record> {
  const rows = load();
  const primary: Record<string, number> = {};
  const secondary: Record<string, number> = {};
  for (const r of rows) {
    const p = String(r.primary_diagnosis ?? "unknown");
    primary[p] = (primary[p] || 0) + 1;
    if (Array.isArray(r.secondary_diagnoses)) {
      for (const d of r.secondary_diagnoses) secondary[String(d)] = (secondary[String(d)] || 0) + 1;
    }
  }
  const toList = (m: Record<string, number>) =>
    Object.entries(m)
      .map(([diagnosis, count]) => ({ diagnosis, count, pct: rows.length ? round2((count / rows.length) * 100) : 0 }))
      .sort((a, b) => b.count - a.count)
      .slice(0, topN);
  return {
    totalDiagnoses: rows.length,
    topPrimaryDiagnoses: toList(primary),
    topSecondaryDiagnoses: toList(secondary),
    topPrimary: Object.entries(primary).sort((a, b) => b[1] - a[1])[0]?.[0] ?? null,
  };
}

export async function lengthOfStayStats(groupByField = "department"): Promise<Record> {
  const rows = load();
  const grouped = groupBy(rows, groupByField);
  const overall = rows.map((r) => Number(r.length_of_stay)).filter((v) => isFinite(v));
  const groups: Record[] = [];
  for (const [key, g] of Object.entries(grouped)) {
    const los = g.map((r) => Number(r.length_of_stay)).filter((v) => isFinite(v));
    groups.push({
      [groupByField]: key,
      admissions: g.length,
      meanLosDays: round2(mean(los)),
      medianLosDays: round2(median(los)),
      p90LosDays: round2(percentile(los, 90)),
      maxLosDays: los.length ? Math.max(...los) : 0,
    });
  }
  groups.sort((a, b) => b.admissions - a.admissions);
  return {
    metric: "length_of_stay",
    overall: {
      meanDays: round2(mean(overall)),
      medianDays: round2(median(overall)),
      p90Days: round2(percentile(overall, 90)),
    },
    byGroup: groups,
  };
}

export async function readmissionRisk(): Promise<Record> {
  const rows = load();
  const grouped = groupBy(rows, "department");
  const byDiag = groupBy(rows, "primary_diagnosis");
  const deptRisk: Record[] = [];
  for (const [dept, g] of Object.entries(grouped)) {
    const read = g.filter((r) => r.readmission_30d === true);
    deptRisk.push({
      department: dept,
      admissions: g.length,
      readmissions: read.length,
      readmissionRatePct: round2((read.length / g.length) * 100),
    });
  }
  const diagRisk: Record[] = [];
  for (const [d, g] of Object.entries(byDiag)) {
    if (g.length < 10) continue;
    const read = g.filter((r) => r.readmission_30d === true);
    const emergency = g.filter((r) => r.emergency_admission === true).length / g.length;
    const avgLos = mean(g.map((r) => Number(r.length_of_stay)).filter((v) => isFinite(v)));
    const avgAge = mean(g.map((r) => Number(r.age)).filter((v) => isFinite(v)));
    const rate = read.length / g.length;
    const riskScore = Math.min(1, rate * 0.5 + emergency * 0.3 + Math.max(0, avgLos - 3) * 0.03 + Math.max(0, avgAge - 60) * 0.005);
    diagRisk.push({
      diagnosis: d,
      admissions: g.length,
      readmissionRatePct: round2(rate * 100),
      emergencySharePct: round2(emergency * 100),
      avgLosDays: round2(avgLos),
      avgAge: round2(avgAge),
      riskScore: round2(riskScore),
      riskLevel: riskScore > 0.4 ? "high" : riskScore > 0.2 ? "medium" : "low",
    });
  }
  diagRisk.sort((a, b) => b.riskScore - a.riskScore);
  deptRisk.sort((a, b) => b.readmissionRatePct - a.readmissionRatePct);
  const overallRead = rows.filter((r) => r.readmission_30d === true).length;
  return {
    metric: "readmission_30d",
    overallRatePct: round2((overallRead / rows.length) * 100),
    byDepartment: deptRisk.slice(0, 10),
    topRiskDiagnoses: diagRisk.slice(0, 10),
  };
}

export async function resourceUtilization(): Promise<Record> {
  const rows = load();
  const deptLoad = groupBy(rows, "department");
  const procedureFreq: Record<string, number> = {};
  const insurance: Record<string, number> = {};
  for (const r of rows) {
    if (Array.isArray(r.procedures)) {
      for (const p of r.procedures) procedureFreq[String(p)] = (procedureFreq[String(p)] || 0) + 1;
    }
    const ins = String(r.insurance_provider ?? "unknown");
    insurance[ins] = (insurance[ins] || 0) + 1;
  }
  const departments: Record[] = [];
  for (const [dept, g] of Object.entries(deptLoad)) {
    const charges = g.map((r) => Number(r.total_charges)).filter((v) => isFinite(v));
    const los = g.map((r) => Number(r.length_of_stay)).filter((v) => isFinite(v));
    departments.push({
      department: dept,
      admissions: g.length,
      shareOfTotalPct: round2((g.length / rows.length) * 100),
      avgCharges: round2(mean(charges)),
      totalCharges: round2(charges.reduce((s, v) => s + v, 0)),
      avgLosDays: round2(mean(los)),
      emergencySharePct: round2((g.filter((r) => r.emergency_admission === true).length / g.length) * 100),
    });
  }
  departments.sort((a, b) => b.admissions - a.admissions);
  const topProcedures = Object.entries(procedureFreq)
    .map(([procedure, count]) => ({ procedure, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);
  return {
    totalAdmissions: rows.length,
    occupancyProxy: { departments, peakDepartment: departments[0]?.department ?? null },
    topProcedures,
    insuranceMix: Object.fromEntries(
      Object.entries(insurance).sort((a, b) => b[1] - a[1]).map(([k, v]) => [k, { count: v, pct: round2((v / rows.length) * 100) }])
    ),
  };
}

export async function treatmentOutcomes(): Promise<Record> {
  const rows = load();
  const overallMortality = rows.filter((r) => r.mortality === true).length;
  const byDiag = groupBy(rows, "primary_diagnosis");
  const byDept = groupBy(rows, "department");
  const outcomesByDiagnosis: Record[] = [];
  for (const [d, g] of Object.entries(byDiag)) {
    if (g.length < 5) continue;
    const mort = g.filter((r) => r.mortality === true).length;
    const charges = g.map((r) => Number(r.total_charges)).filter((v) => isFinite(v));
    const los = g.map((r) => Number(r.length_of_stay)).filter((v) => isFinite(v));
    outcomesByDiagnosis.push({
      diagnosis: d,
      cases: g.length,
      mortalityRatePct: round2((mort / g.length) * 100),
      avgCharges: round2(mean(charges)),
      avgLosDays: round2(mean(los)),
      readmissionRatePct: round2((g.filter((r) => r.readmission_30d === true).length / g.length) * 100),
    });
  }
  const outcomesByDept: Record[] = [];
  for (const [dept, g] of Object.entries(byDept)) {
    const mort = g.filter((r) => r.mortality === true).length;
    outcomesByDept.push({
      department: dept,
      cases: g.length,
      mortalityRatePct: round2((mort / g.length) * 100),
      avgCharges: round2(mean(g.map((r) => Number(r.total_charges)).filter((v) => isFinite(v)))),
    });
  }
  outcomesByDiagnosis.sort((a, b) => b.mortalityRatePct - a.mortalityRatePct);
  outcomesByDept.sort((a, b) => b.mortalityRatePct - a.mortalityRatePct);
  const charges = rows.map((r) => Number(r.total_charges)).filter((v) => isFinite(v));
  const chargesByOutcome = {
    survivorsAvg: round2(mean(rows.filter((r) => r.mortality !== true).map((r) => Number(r.total_charges)).filter((v) => isFinite(v)))),
    mortalityAvg: round2(mean(rows.filter((r) => r.mortality === true).map((r) => Number(r.total_charges)).filter((v) => isFinite(v)))),
  };
  return {
    metric: "mortality",
    overallMortalityRatePct: round2((overallMortality / rows.length) * 100),
    highestMortalityDiagnoses: outcomesByDiagnosis.slice(0, 10),
    departmentOutcomes: outcomesByDept.slice(0, 10),
    chargesByOutcome,
    overallAvgCharges: round2(mean(charges)),
  };
}

export async function hospitalFraudAnomalies(): Promise<Record> {
  const rows = load();
  const charges = rows.map((r) => Number(r.total_charges)).filter((v) => isFinite(v));
  const m = mean(charges);
  const s = stddev(charges);
  const suspicious = rows
    .filter((r) => {
      const c = Number(r.total_charges);
      return isFinite(c) && Math.abs(c - m) / (s || 1) > 2.5;
    })
    .map((r) => ({
      id: r.id,
      patient_name: r.patient_name,
      department: r.department,
      diagnosis: r.primary_diagnosis,
      total_charges: r.total_charges,
      length_of_stay: r.length_of_stay,
      zscore: round2((Number(r.total_charges) - m) / (s || 1)),
    }));
  suspicious.sort((a, b) => b.zscore - a.zscore);
  return {
    method: "charges_zscore_anomaly",
    threshold: 2.5,
    meanCharges: round2(m),
    stddevCharges: round2(s),
    flaggedCount: suspicious.length,
    topSuspicious: suspicious.slice(0, 15),
  };
}

export interface ProcessResult {
  result: string;
  status: string;
  timestamp: string;
}

export async function processItem(input: string): Promise<ProcessResult> {
  return {
    result: `processed: ${input}`,
    status: "completed",
    timestamp: new Date().toISOString(),
  };
}

