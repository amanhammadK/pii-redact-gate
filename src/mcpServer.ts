import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  ListToolsRequestSchema, CallToolRequestSchema,
  type ListToolsResult, type CallToolResult,
} from "@modelcontextprotocol/sdk/types.js";
import {
  query, getRecord, stats,
  demographicsProfile, diagnosisFrequency, lengthOfStayStatistics,
  readmissionRisk, resourceUtilization, treatmentOutcomes, processItem,
} from "./core.js";

export const server = new Server(
  { name: "hospital-records-dataset", version: "2.0.0" },
  { capabilities: { tools: {} } }
);

const text = (r: any): CallToolResult => ({ content: [{ type: "text", text: JSON.stringify(r, null, 2) }] });
const call = async (fn: () => Promise<any>): Promise<CallToolResult> => text(await fn());

server.setRequestHandler(ListToolsRequestSchema, async (): Promise<ListToolsResult> => ({
  tools: [
    {
      name: "query_dataset",
      description: "Filter hospital records by field equality and paginate",
      inputSchema: {
        type: "object",
        properties: {
          filters: { type: "object", description: "e.g. { department: \"Cardiology\" }" },
          limit: { type: "number", default: 25 },
          offset: { type: "number", default: 0 },
        },
      },
    },
    {
      name: "get_record",
      description: "Fetch a single record by id field",
      inputSchema: {
        type: "object",
        properties: { idValue: { type: "string" }, idField: { type: "string", default: "id" } },
        required: ["idValue"],
      },
    },
    {
      name: "get_stats",
      description: "Summary statistics for numeric and categorical fields",
      inputSchema: { type: "object", properties: { fields: { type: "array", items: { type: "string" } } } },
    },
    {
      name: "demographics_profile",
      description: "Patient demographics profiling: age distribution, gender, race, age groups",
      inputSchema: { type: "object", properties: {} },
    },
    {
      name: "diagnosis_frequency",
      description: "Diagnosis and department frequency with seasonal admissions breakdown",
      inputSchema: { type: "object", properties: {} },
    },
    {
      name: "length_of_stay_statistics",
      description: "Length-of-stay statistics by diagnosis, department, and insurance payer",
      inputSchema: { type: "object", properties: {} },
    },
    {
      name: "readmission_risk",
      description: "Readmission risk prediction: rates by cohort plus per-patient risk score model",
      inputSchema: { type: "object", properties: {} },
    },
    {
      name: "resource_utilization",
      description: "Department occupancy, bed-days, charges, and top procedures",
      inputSchema: { type: "object", properties: {} },
    },
    {
      name: "treatment_outcomes",
      description: "Mortality and readmission outcomes by diagnosis, department, and age group",
      inputSchema: { type: "object", properties: {} },
    },
    {
      name: "process_item",
      description: "Generic dispatcher: params.action = demographics|diagnosis_frequency|length_of_stay|readmission_risk|resource_utilization|treatment_outcomes|query|stats",
      inputSchema: {
        type: "object",
        properties: { input: { type: "string" }, params: { type: "object" } },
      },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
  const { name, arguments: args } = request.params;
  switch (name) {
    case "query_dataset":
      return call(() => query((args?.filters as any) || {}, (args?.limit as number) || 25, (args?.offset as number) || 0));
    case "get_record":
      return call(() => getRecord(args?.idValue as string, (args?.idField as string) || "id"));
    case "get_stats":
      return call(() => stats(args?.fields as string[]));
    case "demographics_profile":
      return call(() => demographicsProfile());
    case "diagnosis_frequency":
      return call(() => diagnosisFrequency());
    case "length_of_stay_statistics":
      return call(() => lengthOfStayStatistics());
    case "readmission_risk":
      return call(() => readmissionRisk());
    case "resource_utilization":
      return call(() => resourceUtilization());
    case "treatment_outcomes":
      return call(() => treatmentOutcomes());
    case "process_item":
      return call(() => processItem((args?.input as string) || "", (args?.params as any) || {}));
    default:
      throw new Error("Unknown tool");
  }
});