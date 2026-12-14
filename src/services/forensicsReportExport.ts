import { jsPDF } from 'jspdf';
import { sanitizeCsvCell } from '../storage/indexedDb';
import type { ForensicInvestigation } from '../types/security';

export function generateForensicJson(inv: ForensicInvestigation): string {
  return JSON.stringify(inv, null, 2);
}

export function generateForensicCsv(inv: ForensicInvestigation): string {
  const headers = [
    'Investigation ID',
    'Timestamp',
    'Domain',
    'Normalized URL',
    'Risk Level',
    'Risk Index',
    'Confidence',
    'Status',
    'Indicator Source',
    'Indicator Title',
    'Observed Fact',
  ];

  const rows =
    inv.scanResult.evidence.length > 0
      ? inv.scanResult.evidence.map((ev) => [
          inv.id,
          inv.timestamp,
          inv.domain,
          inv.normalizedUrl,
          inv.scanResult.riskLevel,
          inv.scanResult.riskScore,
          ev.confidence,
          inv.scanResult.status,
          ev.sourceLabel,
          ev.title,
          ev.observedFact,
        ])
      : [
          [
            inv.id,
            inv.timestamp,
            inv.domain,
            inv.normalizedUrl,
            inv.scanResult.riskLevel,
            inv.scanResult.riskScore,
            inv.scanResult.confidence,
            inv.scanResult.status,
            inv.scanResult.detectionSource,
            'No known indicators observed',
            inv.observedFacts[0] ?? '',
          ],
        ];

  return [
    headers.map(sanitizeCsvCell).join(','),
    ...rows.map((r) => r.map(sanitizeCsvCell).join(',')),
  ].join('\n');
}

export function downloadForensicPdf(inv: ForensicInvestigation): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 44;
  const maxWidth = pageWidth - margin * 2;
  let y = 48;

  const ensureSpace = (needed = 40) => {
    if (y + needed > doc.internal.pageSize.getHeight() - 48) {
      doc.addPage();
      y = 48;
    }
  };

  // Header Banner
  doc.setFillColor(8, 14, 24);
  doc.rect(0, 0, pageWidth, 84, 'F');
  doc.setTextColor(32, 207, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('SENTINEL X SECURITY', margin, 36);
  doc.setTextColor(212, 175, 55);
  doc.setFontSize(10);
  doc.text('DIGITAL FORENSICS REPORT · BY SAMABDENNOURTECH', margin, 54);
  doc.setTextColor(140, 161, 188);
  doc.setFont('helvetica', 'normal');
  doc.text(`Investigation ID: ${inv.id}   |   Timestamp: ${inv.timestamp}`, margin, 70);

  y = 108;
  doc.setTextColor(11, 19, 32);

  const writeSectionTitle = (title: string) => {
    ensureSpace(36);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(16, 27, 43);
    doc.text(title, margin, y);
    y += 6;
    doc.setDrawColor(32, 207, 255);
    doc.line(margin, y, pageWidth - margin, y);
    y += 14;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.setTextColor(30, 41, 59);
  };

  const writeWrapped = (text: string, indent = 0) => {
    const lines = doc.splitTextToSize(text, maxWidth - indent) as string[];
    for (const line of lines) {
      ensureSpace(16);
      doc.text(line, margin + indent, y);
      y += 14;
    }
  };

  writeSectionTitle('1. Investigation Summary & Threat Assessment');
  writeWrapped(`Original Input: ${inv.originalUrl}`);
  writeWrapped(`Normalized URL: ${inv.normalizedUrl}`);
  writeWrapped(`Primary Domain: ${inv.domain}`);
  writeWrapped(`Final Destination: ${inv.finalDestination}`);
  writeWrapped(
    `Risk Classification: ${inv.scanResult.riskLevel} (Calibrated Index: ${inv.scanResult.riskScore}/100 | Confidence: ${inv.scanResult.confidence}%)`
  );
  writeWrapped(`Verdict Status: ${inv.scanResult.status}`);
  writeWrapped(`Recommended Action: ${inv.scanResult.recommendedAction}`);
  y += 6;

  writeSectionTitle('2. Directly Observed Technical Facts');
  for (const fact of inv.observedFacts) {
    writeWrapped(`• ${fact}`, 8);
  }
  y += 6;

  writeSectionTitle('3. Redirect Chain Trace');
  if (inv.redirectChain.length === 0) {
    writeWrapped('No HTTP redirect hops recorded.');
  } else {
    for (const hop of inv.redirectChain) {
      writeWrapped(
        `Hop ${hop.step}: [HTTP ${hop.statusCode ?? 'ERR'}] ${hop.url} (${hop.domain})${
          hop.suspiciousIndicators.length ? ` — ${hop.suspiciousIndicators.join('; ')}` : ''
        }`,
        8
      );
    }
  }
  y += 6;

  writeSectionTitle('4. Correlated Indicators & Source References');
  if (inv.scanResult.evidence.length === 0) {
    writeWrapped('No malicious indicators returned across checked sources.');
  } else {
    for (const ev of inv.scanResult.evidence) {
      writeWrapped(
        `• [${ev.sourceLabel}] ${ev.title} (${ev.severity}, Confidence ${ev.confidence}%) — ${ev.evidence}`,
        8
      );
    }
  }
  y += 6;

  writeSectionTitle('5. Analytical Conclusions & Uncertainty Notice');
  for (const concl of inv.analyticalConclusions) {
    writeWrapped(`• ${concl}`, 8);
  }
  if (inv.analysisNotes) {
    y += 4;
    writeWrapped(`Investigator Notes: ${inv.analysisNotes}`);
  }

  doc.save(`sentinel-x-forensics-${inv.domain || 'report'}-${inv.id}.pdf`);
}
