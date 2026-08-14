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

export async function lengthOfStayStatistics(): Promise<DataRecord> {
  const rows = load();
  const los = numericValues(rows, "length_of_stay");
  const byDiagnosis: DataRecord = {};
  const byDepartment: DataRecord = {};
  const byPayer: DataRecord = {};
  for (const r of rows) {
    const d = String(r.primary_diagnosis);
    (byDiagnosis[d] = byDiagnosis[d] || []).push(Number(r.length_of_stay));
    const dep = String(r.department);
    (byDepartment[dep] = byDepartment[dep] || []).push(Number(r.length_of_stay));
    const ins = String(r.insurance_provider);
    (byPayer[ins] = byPayer[ins] || []).push(Number(r.length_of_stay));
  }
  const summarize = (vals: number[]) => ({
    mean: round(mean(vals)),
    median: round(median(vals)),
    p90: round(percentile(vals, 90)),
    p95: round(percentile(vals, 95)),
    max: round(Math.max(...vals)),
  });
  const map = (groups: Record<string, number[]>) => {
    const out: DataRecord = {};
    for (const [k, v] of Object.entries(groups)) out[k] = summarize(v);
    return out;
  };
  const outlierStays = rows.filter((r) => Number(r.length_of_stay) > 14);
  return {
    total: rows.length,
    overall: summarize(los),
    byDiagnosis: map(byDiagnosis),
    byDepartment: map(byDepartment),
    byInsurancePayer: map(byPayer),
    prolongedStaysAbove14Days: { count: outlierStays.length, pct: round((outlierStays.length / rows.length) * 100), topDiagnoses: topEntries(countBy(outlierStays, (r) => String(r.primary_diagnosis)), 5) },
  };
}

export async function readmissionRisk(): Promise<DataRecord> {
  const rows = load();
  const rate = (group: DataRecord[]): number => {
    if (!group.length) return 0;
    const n = group.filter((r) => r.readmission_30d === true || r.readmission_30d === "true").length;
    return n / group.length;
  };
  const byDiagnosis: DataRecord = {};
  const byDepartment: DataRecord = {};
  const byAgeGroup: DataRecord = {};
  const byPayer: DataRecord = {};
  const byGender: DataRecord = {};
  const groups: Record<string, DataRecord[]> = {
    diagnosis: [], department: [], ageGroup: [], payer: [], gender: [],
  };
  for (const r of rows) {
    const diag = String(r.primary_diagnosis);
    const dep = String(r.department);
    const ag = ageGroupOf(Number(r.age) || 0);
    const pay = String(r.insurance_provider);
    const g = String(r.gender);
    (byDiagnosis[diag] = byDiagnosis[diag] || []).push(r);
    (byDepartment[dep] = byDepartment[dep] || []).push(r);
    (byAgeGroup[ag] = byAgeGroup[ag] || []).push(r);
    (byPayer[pay] = byPayer[pay] || []).push(r);
    (byGender[g] = byGender[g] || []).push(r);
  }
  const toPct = (obj: Record<string, DataRecord[]>) => {
    const out: DataRecord = {};
    for (const [k, v] of Object.entries(obj)) out[k] = { count: v.length, readmissionRatePct: round(rate(v) * 100) };
    return out;
  };
  const overall = rate(rows);
  const riskScore = (r: DataRecord): number => {
    let score = 0;
    score += (Number(r.age) || 0) > 70 ? 0.3 : (Number(r.age) || 0) > 50 ? 0.2 : 0;
    if (["Heart Failure", "COPD", "Pneumonia", "Asthma"].includes(String(r.primary_diagnosis))) score += 0.3;
    if (["Medicare", "Medicaid"].includes(String(r.insurance_provider))) score += 0.15;
    if (r.emergency_admission === true || r.emergency_admission === "true") score += 0.1;
    if (Number(r.length_of_stay) > 8) score += 0.15;
    return Math.min(1, score);
  };
  const scored = rows.map((r) => ({ ...r, riskScore: round(riskScore(r)) }));
  const highRisk = scored.filter((r) => Number(r.riskScore) >= 0.5);
  return {
    total: rows.length,
    overallReadmissionRatePct: round(overall * 100),
    byDiagnosis: toPct(byDiagnosis),
    byDepartment: toPct(byDepartment),
    byAgeGroup: toPct(byAgeGroup),
    byPayer: toPct(byPayer),
    byGender: toPct(byGender),
    riskModel: {
      features: ["age>70", "chronic_condition", "public_insurance", "emergency_admission", "long_stay>8"],
      highRiskPatients: highRisk.length,
      highRiskSharePct: round((highRisk.length / rows.length) * 100),
      highRiskActualReadmissionPct: round(rate(highRisk) * 100),
    },
  };
}

export async function resourceUtilization(): Promise<DataRecord> {
  const rows = load();
  const deptRows: Record<string, DataRecord[]> = {};
  for (const r of rows) {
    (deptRows[String(r.department)] = deptRows[String(r.department)] || []).push(r);
  }
  const procedures = countBy(rows, (r) => String(r.procedures));
  const procedureFreq: Record<string, number> = {};
  for (const r of rows) {
    const list = Array.isArray(r.procedures) ? r.procedures : [];
    for (const p of list) procedureFreq[String(p)] = (procedureFreq[String(p)] || 0) + 1;
  }
  const departments: DataRecord[] = [];
  let totalBedDays = 0, totalCharges = 0;
  for (const [dept, group] of Object.entries(deptRows)) {
    const charges = numericValues(group, "total_charges");
    const stays = numericValues(group, "length_of_stay");
    const bedDays = stays.reduce((s, v) => s + v, 0);
    totalBedDays += bedDays;
    totalCharges += charges.reduce((s, v) => s + v, 0);
    const costPerDay = numericValues(group, "cost_per_day");
    departments.push({
      department: dept,
      admissions: group.length,
      sharePct: round((group.length / rows.length) * 100),
      avgCharges: round(mean(charges)),
      avgLengthOfStay: round(mean(stays)),
      totalBedDays: bedDays,
      avgCostPerDay: costPerDay.length ? round(mean(costPerDay)) : round(mean(charges) / (mean(stays) || 1)),
      occupancyProxyPct: round((bedDays / (group.length * 10)) * 100),
    });
  }
  departments.sort((a, b) => b.admissions - a.admissions);
  return {
    total: rows.length,
    totalBedDays,
    totalCharges: round(totalCharges, 0),
    departmentUtilization: departments,
    topProcedures: topEntries(procedureFreq, 10),
  };
}

export async function treatmentOutcomes(): Promise<DataRecord> {
  const rows = load();
  const mortal = (group: DataRecord[]) => {
    if (!group.length) return 0;
    return group.filter((r) => r.mortality === true || r.mortality === "true").length / group.length;
  };
  const byDiagnosis: DataRecord = {};
  const byDepartment: DataRecord = {};
  const byAgeGroup: DataRecord = {};
  for (const r of rows) {
    (byDiagnosis[String(r.primary_diagnosis)] = byDiagnosis[String(r.primary_diagnosis)] || []).push(r);
    (byDepartment[String(r.department)] = byDepartment[String(r.department)] || []).push(r);
    (byAgeGroup[ageGroupOf(Number(r.age) || 0)] = byAgeGroup[ageGroupOf(Number(r.age) || 0)] || []).push(r);
  }
  const toPct = (obj: Record<string, DataRecord[]>) => {
    const out: DataRecord = {};
    for (const [k, v] of Object.entries(obj)) out[k] = { count: v.length, mortalityRatePct: round(mortal(v) * 100) };
    return out;
  };
  const mortalStays = numericValues(rows.filter((r) => r.mortality === true || r.mortality === "true"), "length_of_stay");
  const aliveStays = numericValues(rows.filter((r) => r.mortality !== true && r.mortality !== "true"), "length_of_stay");
  const emergency = rows.filter((r) => r.emergency_admission === true || r.emergency_admission === "true");
  const elective = rows.filter((r) => r.emergency_admission !== true && r.emergency_admission !== "true");
  return {
    total: rows.length,
    overallMortalityRatePct: round(mortal(rows) * 100),
    byDiagnosis: toPct(byDiagnosis),
    byDepartment: toPct(byDepartment),
    byAgeGroup: toPct(byAgeGroup),
    lengthOfStayByOutcome: {
      mortality: { mean: round(mean(mortalStays)), median: round(median(mortalStays)) },
      alive: { mean: round(mean(aliveStays)), median: round(median(aliveStays)) },
    },
    emergencyVsElective: {
      emergency: { count: emergency.length, mortalityPct: round(mortal(emergency) * 100), readmissionPct: round(emergency.filter((r) => r.readmission_30d === true).length / Math.max(emergency.length, 1) * 100) },
      elective: { count: elective.length, mortalityPct: round(mortal(elective) * 100), readmissionPct: round(elective.filter((r) => r.readmission_30d === true).length / Math.max(elective.length, 1) * 100) },
    },
    mostLethalDiagnoses: Object.entries(byDiagnosis).map(([k, v]) => ({ diagnosis: k, mortalityPct: round(mortal(v) * 100) })).sort((a, b) => (b.mortalityPct ?? 0) - (a.mortalityPct ?? 0)).slice(0, 5),
  };
}

/* ------------------------- processItem dispatcher ------------------------- */

export async function processItem(input: string, params: any = {}): Promise<any> {
  const action = (params.action || "query") as string;
  const timestamp = new Date().toISOString();
  try {
    switch (action) {
      case "query":
        return { status: "completed", input, result: await query(params.filters || {}, params.limit || 25, params.offset || 0), timestamp };
      case "stats":
        return { status: "completed", input, result: await stats(params.fields), timestamp };
      case "demographics":
        return { status: "completed", input, result: await demographicsProfile(), timestamp };
      case "diagnosis_frequency":
        return { status: "completed", input, result: await diagnosisFrequency(), timestamp };
      case "length_of_stay":
        return { status: "completed", input, result: await lengthOfStayStatistics(), timestamp };
      case "readmission_risk":
        return { status: "completed", input, result: await readmissionRisk(), timestamp };
      case "resource_utilization":
        return { status: "completed", input, result: await resourceUtilization(), timestamp };
      case "treatment_outcomes":
        return { status: "completed", input, result: await treatmentOutcomes(), timestamp };
      default:
        return { status: "error", input, error: `Unknown action: ${action}`, timestamp };
    }
  } catch (e) {
    return { status: "error", input, error: String(e), timestamp };
  }
}