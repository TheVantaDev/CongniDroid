/* ──────────────────────────────────────────────────────────────
   CogniDroid — In-browser PDF Report Generator
   Fetches /api/jobs/<id>/report and builds a clean A4 report
────────────────────────────────────────────────────────────── */

function showErrBanner(msg) {
  let b = document.getElementById('pdf-err-banner');
  if (!b) {
    b = document.createElement('div');
    b.id = 'pdf-err-banner';
    b.style.cssText = [
      'position:fixed', 'bottom:24px', 'right:24px',
      'background:#7f1d1d', 'color:#fca5a5',
      'border:1px solid #dc2626', 'border-radius:8px',
      'padding:12px 18px', 'font-size:0.85rem', 'z-index:9999',
      'max-width:360px', 'box-shadow:0 4px 20px rgba(0,0,0,0.5)'
    ].join(';');
    document.body.appendChild(b);
  }
  b.textContent = '⚠ ' + msg;
  b.style.display = 'block';
  setTimeout(() => { b.style.display = 'none'; }, 6000);
}

async function downloadJobReport(jobId, btn) {
  console.log('[CogniDroid] downloadJobReport called for', jobId);
  if (!window.jspdf) {
    showErrBanner('PDF library not ready — please refresh the page.');
    return;
  }

  const origText = btn ? btn.textContent : '⬇ PDF';
  if (btn) { btn.disabled = true; btn.textContent = 'Loading…'; }

  let d;
  try {
    const res = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/report`);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || `HTTP ${res.status}`);
    }
    d = await res.json();
    console.log('[CogniDroid] data:', d.app_name, 'score:', d.risk_score);
  } catch (err) {
    showErrBanner('Could not load report: ' + err.message);
    if (btn) { btn.disabled = false; btn.textContent = origText; }
    return;
  }

  try {
    buildPDF(d);
  } catch (err) {
    console.error('[CogniDroid] PDF error:', err);
    showErrBanner('PDF generation failed: ' + err.message);
  }

  if (btn) { btn.disabled = false; btn.textContent = origText; }
}

/* ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   buildPDF — core layout engine
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ */
function buildPDF(d) {
  const { jsPDF } = window.jspdf;

  /* jsPDF creates one blank page by default — we USE it, don't delete it */
  const doc = new jsPDF({ unit: 'mm', format: 'a4', orientation: 'portrait' });

  const W   = 210;    // A4 width
  const H   = 297;    // A4 height
  const MAR = 15;     // left/right margin
  const TW  = W - MAR * 2;
  const BOT = 280;    // bottom safe boundary (footer at 285+)
  let y = 0;

  /* ── Palette ────────────────────────────────────────────────── */
  const C = {
    bg:      [9, 9, 16],
    panel:   [20, 20, 32],
    accent:  [124, 58, 237],
    accentL: [167, 139, 250],
    white:   [238, 242, 248],
    muted:   [100, 116, 139],
    red:     [239,  68,  68],
    yellow:  [245, 158,  11],
    green:   [ 16, 185, 129],
    border:  [35, 38, 55],
  };

  /* ── Core helpers ───────────────────────────────────────────── */
  function fillBg() {
    doc.setFillColor(...C.bg);
    doc.rect(0, 0, W, H, 'F');
  }

  function newPage() {
    doc.addPage();
    fillBg();
    /* accent top bar on each new page */
    doc.setFillColor(...C.accent);
    doc.rect(0, 0, W, 0.8, 'F');
    y = MAR + 4;
  }

  function pageCheck(needed = 10) {
    if (y + needed > BOT) newPage();
  }

  function hRule(color = C.border) {
    pageCheck(5);
    doc.setDrawColor(...color);
    doc.setLineWidth(0.25);
    doc.line(MAR, y, W - MAR, y);
    y += 5;
  }

  /* Write wrapped text; returns nothing, advances y */
  function txt(str, size, color, indent = 0, lineGap = 1.2) {
    const s = String(str || '').trim();
    if (!s) return;
    doc.setFontSize(size);
    doc.setFont("helvetica", 'normal');
    doc.setTextColor(...color);
    const maxW = TW - indent;
    const lines = doc.splitTextToSize(s, maxW);
    lines.forEach(l => {
      pageCheck(size * 0.5 + lineGap);
      doc.text(l, MAR + indent, y);
      y += size * 0.42 + lineGap;
    });
  }

  function sectionBanner(label) {
    pageCheck(14);
    y += 2;
    doc.setFillColor(24, 24, 38);
    doc.roundedRect(MAR, y - 3, TW, 9, 1.5, 1.5, 'F');
    doc.setDrawColor(...C.accent);
    doc.setLineWidth(0.4);
    doc.line(MAR, y - 3, MAR, y + 6);           // left accent bar
    doc.setFontSize(8);
    doc.setFont("helvetica", 'bold');
    doc.setTextColor(...C.accentL);
    doc.text(label.toUpperCase(), MAR + 5, y + 2.5);
    y += 11;
  }

  /* Coloured severity badge, returns badge width */
  function badge(label, bgClr, x, row_y, h = 5.5) {
    doc.setFont("helvetica", 'bold');
    doc.setFontSize(6.5);
    const bw = doc.getTextWidth(label) + 7;
    doc.setFillColor(...bgClr);
    doc.roundedRect(x, row_y - 3.5, bw, h, 1, 1, 'F');
    doc.setTextColor(...C.bg);
    doc.text(label, x + 3.5, row_y + 0.8);
    doc.setFont("helvetica", 'normal');
    return bw;
  }

  /* ── Risk color ─────────────────────────────────────────────── */
  const score     = d.risk_score || 0;
  const riskLabel = (d.risk_label || '').toUpperCase();
  let scoreColor;
  if      (score >= 75 || riskLabel.includes('HIGH') || riskLabel.includes('CRIT')) scoreColor = C.red;
  else if (score >= 40 || riskLabel.includes('MED'))                                 scoreColor = C.yellow;
  else                                                                                scoreColor = C.green;

  /* ══════════════════════════════════════════════════════════════
     PAGE 1 — use the default page jsPDF already created
  ══════════════════════════════════════════════════════════════ */
  fillBg();

  /* ── Top accent bar ─────────────────────────────────────────── */
  doc.setFillColor(...C.accent);
  doc.rect(0, 0, W, 1.5, 'F');

  /* ── Header block ────────────────────────────────────────────── */
  y = 12;

  /* Brand name */
  doc.setFont("helvetica", 'bold');
  doc.setFontSize(20);
  doc.setTextColor(...C.white);
  doc.text('CogniDroid', MAR, y);

  /* Subtitle */
  doc.setFont("helvetica", 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(...C.muted);
  doc.text('AI-Powered Android Malware Analysis Report', MAR, y + 6);

  /* ── Risk circle (top-right corner) ─────────────────────────── */
  const cx = W - MAR - 16;
  const cy = y + 3;
  const R  = 12;

  doc.setFillColor(...scoreColor);
  doc.circle(cx, cy, R, 'F');

  /* Score number centred in circle */
  const scoreStr = String(score);
  doc.setFont("helvetica", 'bold');
  doc.setFontSize(13);
  doc.setTextColor(...C.bg);
  const sw = doc.getTextWidth(scoreStr);
  doc.text(scoreStr, cx - sw / 2, cy + 2.5);

  /* /100 label */
  doc.setFont("helvetica", 'normal');
  doc.setFontSize(5.5);
  doc.text('/100', cx - doc.getTextWidth('/100') / 2, cy + 7);

  /* Risk label below circle */
  doc.setFontSize(7);
  doc.setFont("helvetica", 'bold');
  doc.setTextColor(...scoreColor);
  const rlTxt = riskLabel || 'UNKNOWN';
  const rlW   = doc.getTextWidth(rlTxt);
  doc.text(rlTxt, cx - rlW / 2, cy + R + 5);
  doc.setFont("helvetica", 'normal');

  y = 32;
  hRule([40, 44, 64]);

  /* ── App identity strip ─────────────────────────────────────── */
  const appName = d.app_name || d.sample_name || 'Unknown App';
  doc.setFont("helvetica", 'bold');
  doc.setFontSize(13);
  doc.setTextColor(...C.white);
  doc.text(appName, MAR, y);
  y += 6;

  /* Meta row */
  const meta = [
    d.package_name,
    d.preset_label  ? `Mode: ${d.preset_label}`   : null,
    d.created_at    ? `Scanned: ${d.created_at}`  : null,
    d.duration != null ? `Duration: ${d.duration}s` : null,
  ].filter(Boolean);

  doc.setFont("helvetica", 'normal');
  doc.setFontSize(8);
  doc.setTextColor(...C.muted);
  if (meta.length) {
    /* Split into two rows if too wide */
    const line1 = meta.slice(0, 2).join('   ·   ');
    const line2 = meta.slice(2).join('   ·   ');
    doc.text(line1, MAR, y);
    y += 4.5;
    if (line2) { doc.text(line2, MAR, y); y += 4.5; }
  }

  doc.setFontSize(7.5);
  doc.setTextColor(...C.muted);
  doc.text(`Report generated: ${d.generated_at || new Date().toUTCString()}`, MAR, y);
  y += 7;

  hRule();

  /* ──────────────────────────────────────────────────────────────
     SECTION — Model Detection Signals
  ────────────────────────────────────────────────────────────── */
  const rules  = Array.isArray(d.triggered_rules)        ? d.triggered_rules        : [];
  const combos = Array.isArray(d.triggered_combinations) ? d.triggered_combinations : [];

  sectionBanner('Model Detection Signals');

  if (!rules.length && !combos.length) {
    txt('No significant threat signals detected.', 9, C.green);
  }

  rules.slice(0, 10).forEach(r => {
    pageCheck(12);
    const wt  = r.weight || r.effective_weight || 0;
    const sev = wt >= 10 ? 'HIGH' : wt >= 6 ? 'MED' : 'LOW';
    const sc  = wt >= 10 ? C.red  : wt >= 6 ? C.yellow : C.green;

    /* Row background */
    doc.setFillColor(22, 20, 36);
    doc.roundedRect(MAR, y - 3, TW, 8.5, 1.5, 1.5, 'F');

    /* Badge */
    const bw = badge(sev, sc, MAR + 3, y);

    /* Rule name */
    doc.setFontSize(8.5);
    doc.setFont("helvetica", 'normal');
    doc.setTextColor(...C.white);
    doc.text(String(r.name || ''), MAR + bw + 7, y + 0.8);
    y += 8.5;

    /* Description */
    if (r.desc) {
      doc.setFontSize(7.5);
      doc.setTextColor(...C.muted);
      const dl = doc.splitTextToSize(String(r.desc), TW - 8);
      dl.slice(0, 2).forEach(l => {
        pageCheck(5); doc.text(l, MAR + 4, y); y += 4.2;
      });
    }
    y += 1.5;
  });

  combos.slice(0, 4).forEach(c => {
    pageCheck(12);
    doc.setFillColor(36, 18, 18);
    doc.roundedRect(MAR, y - 3, TW, 8.5, 1.5, 1.5, 'F');
    const bw = badge('COMPOUND', C.red, MAR + 3, y);
    doc.setFontSize(8.5);
    doc.setFont("helvetica", 'normal');
    doc.setTextColor(...C.white);
    doc.text(String(c.name || ''), MAR + bw + 7, y + 0.8);
    y += 8.5;
    if (c.desc) {
      doc.setFontSize(7.5);
      doc.setTextColor(...C.muted);
      const dl = doc.splitTextToSize(String(c.desc), TW - 8);
      dl.slice(0, 2).forEach(l => { pageCheck(5); doc.text(l, MAR + 4, y); y += 4.2; });
    }
    y += 1.5;
  });

  y += 2; hRule();

  /* ──────────────────────────────────────────────────────────────
     SECTION — Dangerous Permissions
  ────────────────────────────────────────────────────────────── */
  const perms = Array.isArray(d.permissions) ? d.permissions : [];
  const dangerPerms = perms.filter(p =>
    ['Dangerous', 'Special'].includes(p.level) ||
    ['SEND_SMS','RECEIVE_SMS','READ_SMS','SYSTEM_ALERT_WINDOW',
     'BIND_ACCESSIBILITY_SERVICE','INSTALL_PACKAGES','RECORD_AUDIO',
     'READ_CONTACTS','GET_ACCOUNTS','WRITE_EXTERNAL_STORAGE',
     'ACCESS_FINE_LOCATION','CAMERA','READ_CALL_LOG','PROCESS_OUTGOING_CALLS',
    ].includes(p.name)
  );

  if (dangerPerms.length) {
    sectionBanner(`Sensitive Permissions  (${dangerPerms.length} flagged)`);
    const COLS = 3;
    const CW   = TW / COLS;
    let col = 0;
    dangerPerms.slice(0, 18).forEach(p => {
      if (col === 0) pageCheck(6);
      doc.setFontSize(7.5);
      doc.setTextColor(...C.red);
      doc.text('• ' + p.name, MAR + col * CW, y);
      col++;
      if (col >= COLS) { col = 0; y += 5.5; }
    });
    if (col > 0) y += 5.5;
    y += 3;
    hRule();
  }

  /* ──────────────────────────────────────────────────────────────
     SECTION — Quick Stats
  ────────────────────────────────────────────────────────────── */
  const statItems = [
    { label: 'Threat Score',  val: `${score} / 100` },
    { label: 'Verdict',       val: riskLabel || 'N/A' },
    { label: 'YARA Signals',  val: String(d.yara_count ?? 0) },
    { label: 'VirusTotal',    val: d.vt_ratio  || 'N/A' },
  ];
  if (d.vt_family) statItems.push({ label: 'Threat Family', val: d.vt_family });

  sectionBanner('Scan Summary');
  pageCheck(20);

  const SW = TW / Math.min(statItems.length, 4);
  statItems.slice(0, 4).forEach((s, i) => {
    const sx = MAR + i * SW;
    doc.setFontSize(7);
    doc.setFont("helvetica", 'normal');
    doc.setTextColor(...C.muted);
    doc.text(s.label.toUpperCase(), sx, y);
    doc.setFontSize(11);
    doc.setFont("helvetica", 'bold');
    /* colour the verdict/score cells */
    let vc = C.white;
    if (s.label === 'Threat Score' || s.label === 'Verdict') vc = scoreColor;
    doc.setTextColor(...vc);
    doc.text(String(s.val), sx, y + 6);
    doc.setFont("helvetica", 'normal');
  });
  y += 16;

  /* Second row if VT family present */
  if (d.vt_family) {
    const sx = MAR;
    doc.setFontSize(7);
    doc.setTextColor(...C.muted);
    doc.text('THREAT FAMILY', sx, y);
    doc.setFontSize(10);
    doc.setFont("helvetica", 'bold');
    doc.setTextColor(...C.red);
    doc.text(d.vt_family, sx, y + 6);
    doc.setFont("helvetica", 'normal');
    y += 14;
  }

  hRule();

  /* ──────────────────────────────────────────────────────────────
     SECTION — AI Analysis & Recommendations
  ────────────────────────────────────────────────────────────── */
  const aiRaw = (d.ai_text || '').trim();
  if (aiRaw) {
    sectionBanner('AI Analysis & Recommendations');

    /* ── Verdict pill ────────────────────────────────────────── */
    const verdMatch = aiRaw.match(/VERDICT\s*:\s*\*{0,2}([A-Z][A-Z\s]+?)\*{0,2}(?:\n|$)/i);
    if (verdMatch) {
      const verd = verdMatch[1].trim();
      let vc = C.yellow;
      if (/MALICIOUS/i.test(verd))          vc = C.red;
      else if (/BENIGN|CLEAN|SAFE/i.test(verd)) vc = C.green;
      pageCheck(12);
      const vpw = doc.getTextWidth(`  VERDICT: ${verd}  `) + 4;
      doc.setFillColor(...vc);
      doc.roundedRect(MAR, y - 3, vpw, 8, 2, 2, 'F');
      doc.setFont("helvetica", 'bold');
      doc.setFontSize(8.5);
      doc.setTextColor(...C.bg);
      doc.text(`VERDICT: ${verd}`, MAR + 4, y + 1.5);
      doc.setFont("helvetica", 'normal');
      y += 11;
    }

    /* ── Strip the IoC block and VERDICT line; render the rest ── */
    const clean = aiRaw
      .replace(/VERDICT\s*:.*$/im, '')
      .replace(/<<SC0PE_IOCS_JSON_START>>[\s\S]*?<<SC0PE_IOCS_JSON_END>>/gi, '')
      .replace(/^\s*IoCs?\s*:[\s\S]*$/im, '')
      .trim();

    /* Split into numbered sections for structured rendering */
    const sections = clean.split(/\n(?=\d+\))/);

    sections.forEach(sec => {
      const secTrim = sec.trim();
      if (!secTrim) return;

      /* Section heading (e.g. "1) OVERALL ASSESSMENT") */
      const headMatch = secTrim.match(/^(\d+\))\s*(.+)/);
      if (headMatch) {
        pageCheck(12);
        y += 2;
        doc.setFont("helvetica", 'bold');
        doc.setFontSize(8.5);
        doc.setTextColor(...C.accentL);
        doc.text(secTrim.split('\n')[0], MAR, y);
        doc.setFont("helvetica", 'normal');
        y += 5.5;

        /* Body lines */
        const bodyLines = secTrim.split('\n').slice(1);
        bodyLines.forEach(line => {
          const l = line.trim();
          if (!l) return;
          pageCheck(6);
          const isBullet = l.startsWith('*') || l.startsWith('-') || l.startsWith('•') || /^\d+\./.test(l);
          doc.setFontSize(8);
          doc.setTextColor(...(isBullet ? C.white : C.muted));
          const indent = isBullet ? 4 : 0;
          const wrapped = doc.splitTextToSize(l, TW - indent - 2);
          wrapped.slice(0, 4).forEach(w => {
            pageCheck(5);
            doc.text(w, MAR + indent, y);
            y += 4.5;
          });
        });
        y += 2;
      } else {
        /* Free text */
        const lines = secTrim.split('\n');
        lines.forEach(line => {
          const l = line.trim();
          if (!l) return;
          pageCheck(6);
          doc.setFontSize(8);
          doc.setTextColor(...C.muted);
          const wrapped = doc.splitTextToSize(l, TW);
          wrapped.slice(0, 3).forEach(w => { pageCheck(5); doc.text(w, MAR, y); y += 4.5; });
        });
      }
    });

    y += 3;
  }

  /* ──────────────────────────────────────────────────────────────
     FOOTER — applied to every page
  ────────────────────────────────────────────────────────────── */
  const total = doc.internal.getNumberOfPages();
  for (let i = 1; i <= total; i++) {
    doc.setPage(i);
    /* Footer bar */
    doc.setFillColor(...C.accent);
    doc.rect(0, H - 8, W, 8, 'F');
    doc.setFontSize(7);
    doc.setFont("helvetica", 'normal');
    doc.setTextColor(220, 205, 255);
    doc.text('BOI CogniDroid — Confidential Security Report', MAR, H - 2.8);
    const pg = `Page ${i} of ${total}`;
    doc.text(pg, W - MAR - doc.getTextWidth(pg), H - 2.8);
  }

  /* ── Save ─────────────────────────────────────────────────── */
  const safeName = (d.sample_name || d.app_name || 'report')
    .replace(/[^a-z0-9_\-]/gi, '_').toLowerCase();
  doc.save(`cognidroid_${safeName}.pdf`);
}
