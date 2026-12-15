import { jsPDF } from 'jspdf';
import type { DetectionIndicator, OfflineExplanation } from '../shared/detectionEngine.ts';
import type { PersistedIncident, PersistedScan } from './types.ts';
import { parseExplanation, parseIndicators, safeParseJson } from './types.ts';

export function exportScanPdfReport(scan: PersistedScan) {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 48;
  const pageWidth = doc.internal.pageSize.getWidth() - margin * 2;
  let y = 52;

  const writeWrapped = (text: string, fontSize = 10, bold = false, color: [number, number, number] = [30, 41, 59]) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(...color);
    const lines = doc.splitTextToSize(text, pageWidth);
    for (const line of lines) {
      if (y > 760) {
        doc.addPage();
        y = 52;
      }
      doc.text(line, margin, y);
      y += fontSize + 5;
    }
  };

  writeWrapped('CYBER CLARITY AI — SECURITY ANALYSIS REPORT', 15, true, [15, 23, 42]);
  y += 4;
  writeWrapped(
    `Report Generated: ${new Date().toUTCString()}   |   Scan Reference: #${Math.abs(scan.id)}   |   Mode: ${scan.analysisMode}`,
    9,
    false,
    [100, 116, 139],
  );
  y += 10;

  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, margin + pageWidth, y);
  y += 18;

  writeWrapped('1. Threat Verdict & Classification', 12, true, [15, 23, 42]);
  writeWrapped(`Channel: ${scan.channel.toUpperCase()}`, 10);
  writeWrapped(`Target: ${scan.targetLabel}`, 10);
  writeWrapped(
    `Verdict: ${scan.verdict.toUpperCase()}   |   Severity: ${scan.severity.toUpperCase()}   |   Risk Score: ${scan.riskScore}/100`,
    10,
    true,
    scan.verdict === 'malicious' ? [220, 38, 38] : scan.verdict === 'suspicious' ? [217, 119, 6] : [22, 163, 74],
  );
  if (scan.fileSha256) {
    writeWrapped(`File SHA-256 Digest: ${scan.fileSha256}`, 9);
  }
  y += 10;

  const explanation: OfflineExplanation | null = parseExplanation(scan.aiExplanationJson);
  if (explanation) {
    writeWrapped('2. Plain-English Threat Explanation', 12, true, [15, 23, 42]);
    writeWrapped(explanation.plainEnglishSummary, 10);
    y += 6;

    if (explanation.potentialConsequences.length > 0) {
      writeWrapped('Potential Consequences:', 10, true);
      for (const c of explanation.potentialConsequences) {
        writeWrapped(`- ${c}`, 10);
      }
      y += 4;
    }

    if (explanation.protectionSteps.length > 0) {
      writeWrapped('Recommended Protection Steps:', 10, true);
      explanation.protectionSteps.forEach((step, idx) => {
        writeWrapped(`${idx + 1}. ${step}`, 10);
      });
      y += 8;
    }
  }

  const indicators: DetectionIndicator[] = parseIndicators(scan.indicatorsJson);
  writeWrapped(`3. Technical Detection Indicators (${indicators.length})`, 12, true, [15, 23, 42]);
  if (indicators.length === 0) {
    writeWrapped('No malicious indicators triggered.', 10);
  } else {
    for (const ind of indicators) {
      writeWrapped(`- [${ind.category}] ${ind.title} (+${ind.weight} risk): ${ind.detail}`, 9.5);
    }
  }
  y += 10;

  writeWrapped('4. Sanitized Content Excerpt (Static Inspection Only)', 12, true, [15, 23, 42]);
  writeWrapped(scan.rawExcerpt.slice(0, 600), 9, false, [71, 85, 105]);

  doc.save(`cyber-clarity-scan-${Math.abs(scan.id)}.pdf`);
}

export function exportIncidentPdfReport(incident: PersistedIncident) {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 48;
  const pageWidth = doc.internal.pageSize.getWidth() - margin * 2;
  let y = 52;

  const writeWrapped = (text: string, fontSize = 10, bold = false, color: [number, number, number] = [30, 41, 59]) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(...color);
    const lines = doc.splitTextToSize(text, pageWidth);
    for (const line of lines) {
      if (y > 760) {
        doc.addPage();
        y = 52;
      }
      doc.text(line, margin, y);
      y += fontSize + 5;
    }
  };

  writeWrapped('CYBER CLARITY AI — FORMAL INCIDENT REPORT', 15, true, [15, 23, 42]);
  y += 4;
  writeWrapped(
    `Incident ID: INC-${incident.id}   |   Created: ${new Date(incident.createdAt).toUTCString()}`,
    9,
    false,
    [100, 116, 139],
  );
  y += 12;

  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, margin + pageWidth, y);
  y += 18;

  writeWrapped(`Title: ${incident.title}`, 11, true);
  writeWrapped(
    `Channel: ${incident.channel.toUpperCase()}   |   Severity: ${incident.severity.toUpperCase()}   |   Status: ${incident.status.toUpperCase()}`,
    10,
  );
  writeWrapped(`Administrators Notified: ${incident.adminNotified ? 'Yes' : 'No'}`, 10);
  y += 10;

  const actions = safeParseJson<string[]>(incident.automatedActionsJson, []);
  writeWrapped('Controlled Automated Responses Executed', 12, true, [15, 23, 42]);
  if (actions.length === 0) {
    writeWrapped('No automated containment actions recorded.', 10);
  } else {
    actions.forEach((a, idx) => writeWrapped(`${idx + 1}. ${a}`, 10));
  }
  y += 10;

  writeWrapped('Administrator Resolution Notes', 12, true, [15, 23, 42]);
  writeWrapped(incident.resolutionNotes || 'No resolution notes recorded yet.', 10);

  doc.save(`cyber-clarity-incident-${incident.id}.pdf`);
}
