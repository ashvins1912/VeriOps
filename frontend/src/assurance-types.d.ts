// Versioned evidence envelopes; findings are not a release approval.
export type Sha256 = string;
export type Confidence = 'DETERMINISTIC' | 'HEURISTIC_UNVERIFIED';
export type EvidenceKind = 'ASTNodeRef' | 'LineageTrace' | 'MigrationDiff' | 'SanitizedTraceArtifact' | 'TestExecutionResult' | 'CrossLayerLink' | 'ConfigurationReviewLead' | 'TLSHandshakeTrace' | 'HTTPExchangeTrace' | 'CallPathProof' | 'TestRunArtifact';
export interface EvidenceArtifact { kind: EvidenceKind; artifact_sha256: Sha256; probe_id?: string; }
export interface VeriOpsFinding {
  schema_version: 1; finding_id: Sha256; revision: string; analyzer: string;
  analyzer_version: string; rule_id: string; severity: 'CRITICAL'|'HIGH'|'MEDIUM'|'LOW'|'INFO';
  confidence: Confidence; status: 'DETECTED'; automatic_candidate: false;
  evidence: EvidenceArtifact[]; policy_block?: boolean; file?: string; line?: number;
}
export interface FileInvariantSpec {
  kind: 'FileInvariantSpec'; schema_version: 1; revision: string; file: string;
  required_checks: string[]; runtime_proven: false; protected_nodes: EvidenceArtifact[];
  protected_nodes_incomplete: boolean;
}
export interface ComplianceProof {
  kind: 'ComplianceProof'; revision: string; findings: VeriOpsFinding[];
  certification: false; production_approved: false; unresolved: string[];
}
export interface SynthesizedIncidentTest {
  kind: 'SynthesizedIncidentTest'; revision: string; findings: VeriOpsFinding[];
  test_source?: string; evidence?: EvidenceArtifact; incident_source_revision?: string;
  red_verified: false; green_verified: false; production_approved: false;
}
export interface RolloutCompatibilityReport {
  kind: 'RolloutCompatibilityReport'; revision: string; base: string;
  findings: VeriOpsFinding[]; status: 'BLOCKED_EXPAND_ONLY_POLICY'|'REVIEW_REQUIRED';
  compatibility_proven: false; production_approved: false; artifact_sha256: Sha256;
}
