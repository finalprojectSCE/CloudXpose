export type ViewState = "dashboard" | "config" | "recon" | "results" | "about";

export interface AppConfig {
  securityTrailsKey: string;
  maxThreads: number;
  requestTimeout: number;
}

export interface LogEntry {
  timestamp: string;
  level: "INFO" | "WARN" | "ERROR" | "SUCCESS";
  message: string;
}

export interface SampledFileInfo {
  key: string;
  size: number;
  content_preview: string;
}

export interface DiscoveredBucket {
  id: string;
  name: string;
  status: "EXPOSED" | "BLIND" | "SECURE";
  provider: "AWS S3" | "Azure Blob" | "GCP Storage";
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  discoveryMethod: "GenAI" | "OSINT" | "Brute Force" | "Deterministic-OSINT";
  discoverySource?: "CNAME" | "JS-Scraping" | "Fuzzing";
  httpStatus: number;
  findings?: string;
  aws_region?: string;
  timestamp: string;
  has_sensitive_data?: boolean;
  sensitivity_reason?: string;
  sampled_files?: SampledFileInfo[];
}

export interface ReconRecord {
  subdomain: string;
  provider: string;
  cname_target?: string | null;
  ip_addresses?: string[];
  recordType: "IP" | "CNAME" | "TXT" | "UNKNOWN";
  value: string;
}

export interface PipelineResolvedHost {
  host: string;
  ip_addresses: string[];
  cname_target?: string | null;
  is_live: boolean;
  aws_s3_cname_match: boolean;
  bucket_from_cname?: string | null;
}

export interface PipelineBucketExposure {
  bucket: string;
  status: "EXPOSED" | "ACCESS_DENIED" | "NOT_FOUND" | "UNKNOWN";
  http_status: number;
  reason: string;
  discoverySource: "CNAME" | "JS-Scraping" | "Fuzzing";
}

export interface PipelineProbeResult {
  name: string;
  exposed: boolean;
  http_status: number;
  list_error?: string | null;
  aws_region?: string | null;
  sampled_files?: SampledFileInfo[];
}

export interface ExecutionMetrics {
  stage_1?: number;
  stage_2?: number;
  stage_3?: number;
  stage_4?: number;
  stage_5?: number;
  stage_6?: number;
  stage_7?: number;
  total_runtime?: number;
}

export interface BucketRiskAnalysis {
  bucket: string;
  sensitive_files_found: string[];
  risk_level: string;
  risk_score: number;
  summary: string;
  remediation: string[];
  analysis_source: string;
}

export interface S3PipelineResponse {
  domain: string;
  stage1: { active_subdomains: string[] };
  stage2: { favicon_hash?: number; candidate_origin_ips?: string[] };
  stage3: { merged_subdomains: string[] };
  stage4: { bucket_candidates: string[] };
  stage5: { resolved_hosts: PipelineResolvedHost[] };
  stage6: {
    exposed_assets: PipelineBucketExposure[];
    misses_and_errors: PipelineBucketExposure[];
    probe_results: PipelineProbeResult[];
  };
  stage7: {
    bucket_analyses: BucketRiskAnalysis[];
    buckets_analyzed: number;
    buckets_with_sensitive_files: number;
    executive_summary_markdown?: string;
  };
  execution_metrics?: ExecutionMetrics;
}

export interface ScanResult {
  domain: string;
  subdomainsFound: number;
  riskScore: number;
  aiAnalysis: string;
  generatedBuckets: number;
  generationSource: "ai" | "deterministic";
  generationModel?: string;
  buckets: DiscoveredBucket[];
  reconRecords: ReconRecord[];
  executionMetrics?: ExecutionMetrics;
  missesAndErrors?: PipelineBucketExposure[];
  executiveSummaryMarkdown?: string;
}

export type ReportFormat = "pdf" | "docx" | "txt" | "md";

export interface WsScanHit {
  bucket: string;
  status: number;
  status_text?: string;
  discoverySource?: "CNAME" | "JS-Scraping" | "Fuzzing";
}

export interface LiveScanCallbacks {
  onProgress?: (percent: number, message: string) => void;
  onLiveLog?: (message: string) => void;
  onHit?: (hit: WsScanHit) => void;
  onCompleteReport?: (report: any) => void;
  onRegisterCancel?: (cancel: () => void) => void;
}

export type ScanProfile = "full" | "passive" | "dryrun";

export interface ScanProfileOption {
  value: ScanProfile;
  label: string;
  description: string;
}
