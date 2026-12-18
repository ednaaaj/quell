export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Category = 'secret' | 'security' | 'data_leak' | 'resource_leak' | 'complexity' | 'smell' | 'duplication';

export interface QualityGateConfig {
  max_secrets?: number;
  max_critical?: number;
  max_high?: number;
  max_duplication_percent?: number;
}

export interface QuellConfig {
  exclude?: string[];
  max_complexity?: number;
  max_function_lines?: number;
  max_nesting?: number;
  min_duplicate_lines?: number;
  quality_gate?: QualityGateConfig;
}

export interface Finding {
  rule_id: string;
  title: string;
  message: string;
  severity: Severity;
  category: Category;
  file: string;
  line: number;
  column: number;
  snippet: string;
  suggestion: string;
}

export interface DuplicateBlock {
  file_a: string;
  start_line_a: number;
  end_line_a: number;
  file_b: string;
  start_line_b: number;
  end_line_b: number;
  lines: number;
}

export interface ScanReport {
  tool: string;
  version: string;
  root: string;
  summary: {
    files_scanned: number;
    total_lines: number;
    total_issues: number;
    by_severity: Record<string, number>;
    by_category: Record<string, number>;
    duplication_percent: number;
    duplicated_lines: number;
    duration_ms: number;
    grade: string;
  };
  quality_gate: {
    passed: boolean;
    failures: string[];
  };
  findings: Finding[];
  duplicates: DuplicateBlock[];
}

export function defineConfig(config: QuellConfig): QuellConfig {
  return config;
}
