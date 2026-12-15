import { runEvaluationSuite } from '../src/shared/evaluationDataset.ts';
import { analyzeQnxEvent } from '../src/shared/qnxAnalyzer.ts';

const report = runEvaluationSuite();

console.log('==============================================================');
console.log(' CYBER CLARITY AI — MEASURED DETECTION EVALUATION REPORT');
console.log('==============================================================');
console.log(`Dataset:      ${report.datasetVersion}`);
console.log(`Executed At:  ${report.executedAt}`);
console.log(`Total Cases:  ${report.totalSamples}`);
console.log('');
console.log('Overall Confusion Matrix:');
console.log(`  True Positives  (TP): ${report.tp}`);
console.log(`  False Positives (FP): ${report.fp}`);
console.log(`  True Negatives  (TN): ${report.tn}`);
console.log(`  False Negatives (FN): ${report.fn}`);
console.log('');
console.log('Overall Measured Metrics:');
console.log(`  Accuracy : ${report.accuracy.toFixed(2)}%`);
console.log(`  Precision: ${report.precision.toFixed(2)}%`);
console.log(`  Recall   : ${report.recall.toFixed(2)}%`);
console.log(`  F1-Score : ${report.f1Score.toFixed(2)}%`);
console.log('');
console.log('Per-Channel Breakdown:');
for (const ch of report.perChannel) {
  console.log(
    `  [${ch.channel.padEnd(10)}] N=${ch.total} | TP=${ch.tp} FP=${ch.fp} TN=${ch.tn} FN=${ch.fn} | Acc=${ch.accuracy.toFixed(1)}% Prec=${ch.precision.toFixed(1)}% Rec=${ch.recall.toFixed(1)}% F1=${ch.f1Score.toFixed(1)}%`,
  );
}

const misclassified = report.outcomes.filter((o) => !o.correct);
if (misclassified.length > 0) {
  console.log('\nMisclassified Cases:');
  for (const m of misclassified) {
    console.log(`  - ${m.id} (${m.channel}): truth=${m.groundTruth} predicted=${m.predicted} score=${m.riskScore} (${m.description})`);
  }
} else {
  console.log('\nMisclassified Cases: None (0 errors on benchmark suite)');
}

// Also verify QNX analyzer test assertions
const qnxEscalation = analyzeQnxEvent({
  nodeId: 'qnx-ecu-test-01',
  eventType: 'unauthorized_uid_change',
  pid: 4120,
  processName: 'diag_helper',
  ruid: 1000,
  euid: 0,
  binaryPath: '/tmp/diag_helper',
  details: 'Unexpected privilege transition to euid=0 from /tmp binary',
});

const qnxSafeGuardrail = analyzeQnxEvent({
  nodeId: 'qnx-ecu-test-01',
  eventType: 'secpol_violation',
  pid: 12,
  processName: 'io-sock',
  details: 'Socket manager secpol audit event',
});

console.log('\nQNX 8.0 Analyzer Verification:');
console.log(
  `  Privilege escalation test -> verdict=${qnxEscalation.verdict}, severity=${qnxEscalation.severity}, score=${qnxEscalation.riskScore}/100`,
);
console.log(
  `  Critical RTOS guardrail test (io-sock) -> protected=${qnxSafeGuardrail.safeResponseActions.some((a) => a.includes('automated termination disabled'))}`,
);
