export interface PolicyDiagnosticSource {
	name: string;
	revision?: string;
	version?: number;
}

export interface UnenforcedPolicy {
	policyId: string;
	stage: 'compilation' | 'evaluation' | 'unknown';
	errorKind: string;
	message: string;
}

export interface PolicyDegradation {
	policies: UnenforcedPolicy[];
	/** Resource membership does not map Cedar ids to exact policy revisions. */
	programSources: PolicyDiagnosticSource[];
}
