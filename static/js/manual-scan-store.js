/*
 * Manual-scan persistence fallback for ShieldMail.
 *
 * Production may run on serverless instances with ephemeral SQLite, so a
 * manual scan row can exist on the instance that handled the scan and be
 * absent after reload. Signed-in manual scans therefore also keep a
 * metadata-only copy in this browser (never the email body/preview) and
 * merge it with server history. When the server database is durable, the
 * server row carries the same scan_uid and de-duplication prevents the
 * local copy from being counted twice.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.ShieldMailManualScans = api;
})(typeof window !== 'undefined' ? window : null, function () {
  'use strict';

  const STORAGE_PREFIX = 'shieldmail_manual_scans_v1:';
  const HISTORY_CACHE_PREFIX = 'shieldmail_scan_history_cache_v1:';
  const MAX_RECORDS = 200;
  const MAX_SIGNALS = 20;

  function cleanString(value, maxLength) {
    return String(value == null ? '' : value).slice(0, maxLength || 500);
  }

  // Server rows from older builds carry naive UTC strings
  // ("2026-12-07 17:01:00"); Date.parse would read those as LOCAL
  // time and shift inbox rows by the UTC offset while manual rows
  // (ISO with Z) displayed correctly. Treat naive as UTC everywhere.
  function parseScanDate(value) {
    if (!value) return NaN;
    let text = String(value).trim();
    if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(text)) {
      text = text.replace(' ', 'T') + 'Z';
    }
    return Date.parse(text);
  }

  function normalizeScanDate(value) {
    const ts = parseScanDate(value);
    return Number.isFinite(ts) ? new Date(ts).toISOString() : cleanString(value, 80);
  }

  function ownerKey(user) {
    if (!user) return '';
    const email = cleanString(user.email, 320).trim().toLowerCase();
    if (email) return 'email:' + email;
    if (user.id != null && String(user.id).trim()) return 'id:' + String(user.id).trim();
    return '';
  }

  function storageKey(user) {
    const owner = ownerKey(user);
    return owner ? STORAGE_PREFIX + owner : '';
  }

  function fallbackUid() {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
    return 'local-' + Date.now().toString(36) + '-' +
      Math.random().toString(36).slice(2, 12);
  }

  function normalizeSignal(signal) {
    if (!signal || typeof signal !== 'object') return null;
    return {
      rule_id: cleanString(signal.rule_id || 'RULE-SIG', 80),
      type: cleanString(signal.type || signal.indicator_type || 'General Threat', 120),
      severity: cleanString(signal.severity || 'Medium', 40),
      weight: Number(signal.weight) || 0,
      description: cleanString(signal.description || signal.detail || '', 500)
    };
  }

  function recordFromResult(result, user, nowIso) {
    if (!result || typeof result !== 'object' || !ownerKey(user)) return null;
    const scanUid = cleanString(result.scan_uid || fallbackUid(), 100);
    const indicators = (Array.isArray(result.indicators) ? result.indicators : [])
      .slice(0, MAX_SIGNALS).map(normalizeSignal).filter(Boolean);
    const scanDate = normalizeScanDate(result.scan_date || nowIso || new Date().toISOString());
    return {
      id: 'local:' + scanUid,
      scan_uid: scanUid,
      server_scan_id: result.scan_id == null ? null : result.scan_id,
      owner: ownerKey(user),
      sender: cleanString(result.sender || 'Unknown Sender', 500),
      subject: cleanString(result.subject || '(No Subject)', 500),
      final_risk_score: Number(result.final_risk_score) || 0,
      verdict: cleanString(result.verdict || 'Scanned', 100),
      action: cleanString(result.action || '', 200),
      input_type: cleanString(
        result.input_type || (result.email_metadata && result.email_metadata.input_type) || 'manual_scan', 80),
      scan_date: scanDate,
      external_message_id: cleanString(result.external_message_id, 200) || null,
      message_id: cleanString(result.message_id, 300).replace(/^<|>$/g, '').toLowerCase() || null,
      message_date: result.message_date ? normalizeScanDate(result.message_date) : null,
      technical_score: Number(result.technical_score) || 0,
      link_score: Number(result.link_score) || 0,
      ai_score: Number(result.ai_score) || 0,
      ai_summary: cleanString(result.ai_summary || '', 1000),
      spf_status: cleanString(result.spf_status || 'NOT PROVIDED', 40),
      dkim_status: cleanString(result.dkim_status || 'NOT PROVIDED', 40),
      dmarc_status: cleanString(result.dmarc_status || 'NOT PROVIDED', 40),
      indicators: indicators,
      threat_count: indicators.length,
      source: 'manual_local'
      // Deliberately no body, safe_preview, clean_preview, links or headers.
    };
  }

  function normalizeStoredRecord(record, user) {
    if (!record || typeof record !== 'object') return null;
    const owner = ownerKey(user);
    if (!owner || record.owner !== owner) return null;
    const normalized = recordFromResult({
      scan_uid: record.scan_uid,
      scan_id: record.server_scan_id,
      sender: record.sender,
      subject: record.subject,
      final_risk_score: record.final_risk_score,
      verdict: record.verdict,
      action: record.action,
      input_type: record.input_type,
      scan_date: record.scan_date,
      external_message_id: record.external_message_id,
      message_id: record.message_id,
      message_date: record.message_date,
      technical_score: record.technical_score,
      link_score: record.link_score,
      ai_score: record.ai_score,
      ai_summary: record.ai_summary,
      spf_status: record.spf_status,
      dkim_status: record.dkim_status,
      dmarc_status: record.dmarc_status,
      indicators: record.indicators
    }, user, record.scan_date);
    return normalized;
  }

  function sortRecords(records) {
    return records.slice().sort(function (a, b) {
      const ta = parseScanDate(a.scan_date);
      const tb = parseScanDate(b.scan_date);
      const byDate = (Number.isFinite(tb) ? tb : 0) - (Number.isFinite(ta) ? ta : 0);
      if (byDate) return byDate;
      return String(b.scan_uid || b.id || '').localeCompare(String(a.scan_uid || a.id || ''));
    });
  }

  function loadRecords(storage, user) {
    const key = storageKey(user);
    if (!key || !storage) return [];
    try {
      const parsed = JSON.parse(storage.getItem(key) || '[]');
      if (!Array.isArray(parsed)) return [];
      return sortRecords(parsed.map(function (r) {
        return normalizeStoredRecord(r, user);
      }).filter(Boolean)).slice(0, MAX_RECORDS);
    } catch (e) {
      return [];
    }
  }

  function saveRecords(storage, user, records) {
    const key = storageKey(user);
    if (!key || !storage) return false;
    try {
      const normalized = sortRecords((records || []).map(function (r) {
        return normalizeStoredRecord(r, user);
      }).filter(Boolean)).slice(0, MAX_RECORDS);
      storage.setItem(key, JSON.stringify(normalized));
      return true;
    } catch (e) {
      return false;
    }
  }

  function rememberResult(storage, result, user, nowIso) {
    const record = recordFromResult(result, user, nowIso);
    if (!record) return null;
    const existing = loadRecords(storage, user).filter(function (r) {
      return r.scan_uid !== record.scan_uid;
    });
    saveRecords(storage, user, [record].concat(existing));
    return record;
  }

  function clearRecords(storage, user) {
    const key = storageKey(user);
    if (key && storage) {
      try { storage.removeItem(key); } catch (e) {}
    }
    clearCachedRecords(storage, user);
  }

  function compositeKey(record) {
    return [
      cleanString(record.sender, 500).trim().toLowerCase(),
      cleanString(record.subject, 500).trim().toLowerCase(),
      String(Number(record.final_risk_score) || 0),
      cleanString(record.verdict, 100).trim().toLowerCase(),
      cleanString(record.input_type, 80).trim().toLowerCase()
    ].join('|');
  }

  function datesClose(a, b) {
    const ta = parseScanDate(a);
    const tb = parseScanDate(b);
    if (!Number.isFinite(ta) || !Number.isFinite(tb)) return false;
    return Math.abs(ta - tb) <= 10 * 60 * 1000;
  }

  function senderEmail(record) {
    const sender = cleanString(record && record.sender, 500).trim().toLowerCase();
    const match = sender.match(/<([^>]+)>/);
    return (match ? match[1] : sender).trim();
  }

  function isSyntheticUid(uid) {
    return !uid || String(uid).indexOf('row:') === 0 ||
      String(uid).indexOf('local:') === 0;
  }

  function mailboxIdentity(record) {
    if (!record) return '';
    const external = cleanString(record.external_message_id, 200).trim();
    if (external) return 'external:' + external;
    const messageId = cleanString(record.message_id, 300).trim()
      .replace(/^<|>$/g, '').toLowerCase();
    if (messageId) return 'message_id:' + messageId;
    if (record.message_date) {
      const ts = parseScanDate(record.message_date);
      if (Number.isFinite(ts)) return 'message_date:' + new Date(ts).toISOString();
    }
    return '';
  }

  function isMailboxRecord(record) {
    return cleanString(record && record.input_type, 80) === 'mailbox_sync';
  }

  function isSameScan(a, b) {
    if (!a || !b) return false;
    // Same mailbox email by stable identity, however many times it was
    // re-synced/re-scanned and whichever instance produced the row.
    // Identity wins over scan_uid: pre-fix duplicates carry random
    // UIDs for the same email.
    if (isMailboxRecord(a) && isMailboxRecord(b)) {
      const identityA = mailboxIdentity(a);
      const identityB = mailboxIdentity(b);
      if (identityA && identityB) return identityA === identityB;
    }
    if (!isSyntheticUid(a.scan_uid) && !isSyntheticUid(b.scan_uid)) {
      return String(a.scan_uid) === String(b.scan_uid);
    }
    if (a.id != null && b.id != null && String(a.id) === String(b.id) &&
        cleanString(a.source, 40) === cleanString(b.source, 40)) {
      return true;
    }
    const local = a.source === 'manual_local' ? a : (b.source === 'manual_local' ? b : null);
    const other = local === a ? b : a;
    if (local && local.server_scan_id != null &&
        String(other.id) === String(local.server_scan_id) &&
        compositeKey(other) === compositeKey(local) &&
        datesClose(other.scan_date, local.scan_date)) {
      return true;
    }
    return false;
  }

  function recordRichness(record) {
    let score = 0;
    if (Array.isArray(record.indicators)) score += record.indicators.length * 2;
    if (record.ai_summary) score += 2;
    if (record.source === 'scan') score += 3;
    else if (record.source === 'manual_local') score += 2;
    else if (record.source === 'mailbox') score += 1;
    if (!isSyntheticUid(record.scan_uid)) score += 2;
    if (mailboxIdentity(record)) score += 2;
    return score;
  }

  // Legacy mailbox rows (cached before stable identity existed) were
  // appended once per sync as a batch: two same-subject alerts scanned
  // together, then both again after reload. Pairwise sender+subject
  // matching cannot tell duplicates from distinct same-subject mail,
  // so collapse by batch: keep the largest timestamp cluster
  // (10-minute window) per sender+subject. When identity-backed rows
  // exist for that sender+subject, legacy rows are their duplicates.
  function collapseLegacyMailboxRows(records) {
    const groups = {};
    const passthrough = [];
    (records || []).forEach(function (record) {
      if (!isMailboxRecord(record)) { passthrough.push(record); return; }
      const key = senderEmail(record) + '|' +
        cleanString(record.subject, 500).trim().toLowerCase();
      (groups[key] = groups[key] || []).push(record);
    });
    Object.keys(groups).forEach(function (key) {
      const group = groups[key];
      const identified = group.filter(function (r) { return mailboxIdentity(r); });
      const legacy = group.filter(function (r) { return !mailboxIdentity(r); });
      passthrough.push.apply(passthrough, identified);
      if (!legacy.length || identified.length) return;
      // Exact duplicates (same email as scan_history row and as
      // mailbox row at the same instant) collapse first; distinct
      // same-subject alerts scanned seconds apart survive.
      const exact = new Map();
      legacy.forEach(function (record) {
        const key = normalizeScanDate(record.scan_date) || '';
        const prior = exact.get(key);
        if (!prior || recordRichness(record) > recordRichness(prior)) {
          exact.set(key, record);
        }
      });
      const ordered = Array.from(exact.values()).sort(function (a, b) {
        return (parseScanDate(a.scan_date) || 0) - (parseScanDate(b.scan_date) || 0);
      });
      const clusters = [];
      ordered.forEach(function (record) {
        const ts = parseScanDate(record.scan_date) || 0;
        const last = clusters[clusters.length - 1];
        if (last && ts - (parseScanDate(last[last.length - 1].scan_date) || 0) <= 600000) {
          last.push(record);
        } else {
          clusters.push([record]);
        }
      });
      let best = clusters[0];
      clusters.forEach(function (cluster) {
        const clusterTs = parseScanDate(cluster[cluster.length - 1].scan_date) || 0;
        const bestTs = parseScanDate(best[best.length - 1].scan_date) || 0;
        if (cluster.length > best.length ||
            (cluster.length === best.length && clusterTs > bestTs)) best = cluster;
      });
      passthrough.push.apply(passthrough, best);
    });
    return passthrough;
  }

  function dedupeRecords(records) {
    const out = [];
    collapseLegacyMailboxRows(records || []).forEach(function (record) {
      if (!record || typeof record !== 'object') return;
      const idx = out.findIndex(function (row) { return isSameScan(row, record); });
      if (idx === -1) out.push(record);
      else {
        const kept = recordRichness(record) > recordRichness(out[idx])
          ? record : out[idx];
        const other = kept === record ? out[idx] : record;
        const keptTs = parseScanDate(kept.scan_date);
        const otherTs = parseScanDate(other.scan_date);
        // First deep-scan time stands; re-sync duplicates must not
        // reorder the Log.
        if (Number.isFinite(otherTs) &&
            (!Number.isFinite(keptTs) || otherTs < keptTs)) {
          out[idx] = Object.assign({}, kept, { scan_date: other.scan_date });
        } else {
          out[idx] = kept;
        }
      }
    });
    return sortRecords(out);
  }

  function mergeRecords(serverRecords, localRecords) {
    return dedupeRecords(
      (Array.isArray(serverRecords) ? serverRecords : [])
        .concat(Array.isArray(localRecords) ? localRecords : []));
  }

  // Merged-history cache: ephemeral instances can return a subset (or
  // a different subset) of the Log per request, making totals drop
  // across reloads. Cache the merged metadata-only set per user and
  // merge it back in so the visible Log never shrinks.
  function historyCacheKey(user) {
    const owner = ownerKey(user);
    return owner ? HISTORY_CACHE_PREFIX + owner : '';
  }

  function normalizeHistoryRecord(record, user) {
    if (!record || typeof record !== 'object' || !ownerKey(user)) return null;
    const source = cleanString(record.source || 'scan', 40);
    const scanUid = cleanString(record.scan_uid, 100) ||
      ('row:' + source + ':' + cleanString(record.id, 100));
    const indicators = (Array.isArray(record.indicators) ? record.indicators : [])
      .slice(0, MAX_SIGNALS).map(normalizeSignal).filter(Boolean);
    return {
      id: record.id == null ? 'local:' + scanUid : record.id,
      scan_uid: scanUid,
      server_scan_id: record.server_scan_id == null ? null : record.server_scan_id,
      owner: ownerKey(user),
      sender: cleanString(record.sender || 'Unknown Sender', 500),
      subject: cleanString(record.subject || '(No Subject)', 500),
      final_risk_score: Number(record.final_risk_score) || 0,
      verdict: cleanString(record.verdict || 'Scanned', 100),
      action: cleanString(record.action || '', 200),
      input_type: cleanString(record.input_type || 'manual_scan', 80),
      scan_date: record.scan_date ? normalizeScanDate(record.scan_date) : '',
      external_message_id: cleanString(record.external_message_id, 200) || null,
      message_id: cleanString(record.message_id, 300).replace(/^<|>$/g, '').toLowerCase() || null,
      message_date: record.message_date ? normalizeScanDate(record.message_date) : null,
      technical_score: Number(record.technical_score) || 0,
      link_score: Number(record.link_score) || 0,
      ai_score: Number(record.ai_score) || 0,
      ai_summary: cleanString(record.ai_summary || '', 1000),
      spf_status: cleanString(record.spf_status || 'NOT PROVIDED', 40),
      dkim_status: cleanString(record.dkim_status || 'NOT PROVIDED', 40),
      dmarc_status: cleanString(record.dmarc_status || 'NOT PROVIDED', 40),
      indicators: indicators,
      threat_count: Number(record.threat_count) || indicators.length,
      source: source
    };
  }

  function loadCachedRecords(storage, user) {
    const key = historyCacheKey(user);
    if (!key || !storage) return [];
    try {
      const parsed = JSON.parse(storage.getItem(key) || '[]');
      if (!Array.isArray(parsed)) return [];
      return dedupeRecords(parsed.map(function (r) {
        return (!r || r.owner === ownerKey(user))
          ? normalizeHistoryRecord(r, user) : null;
      }).filter(Boolean)).slice(0, MAX_RECORDS);
    } catch (e) {
      return [];
    }
  }

  function cacheRecords(storage, user, records) {
    const key = historyCacheKey(user);
    if (!key || !storage) return false;
    try {
      const normalized = dedupeRecords((records || []).map(function (r) {
        return normalizeHistoryRecord(r, user);
      }).filter(Boolean)).slice(0, MAX_RECORDS);
      storage.setItem(key, JSON.stringify(normalized));
      return true;
    } catch (e) {
      return false;
    }
  }

  function clearCachedRecords(storage, user) {
    const key = historyCacheKey(user);
    if (!key || !storage) return;
    try { storage.removeItem(key); } catch (e) {}
  }

  function category(record) {
    const verdict = cleanString(record && record.verdict, 100).toLowerCase();
    const score = Number(record && record.final_risk_score) || 0;
    if (verdict.indexOf('high') !== -1 || verdict.indexOf('phish') !== -1 || score >= 70) {
      return 'phishing';
    }
    if (verdict.indexOf('suspicious') !== -1 || verdict.indexOf('warning') !== -1 || score >= 31) {
      return 'suspicious';
    }
    return 'safe';
  }

  function countsFromRecords(records) {
    const counts = { total: 0, phishing: 0, suspicious: 0, safe: 0 };
    (records || []).forEach(function (record) {
      counts.total += 1;
      counts[category(record)] += 1;
    });
    return counts;
  }

  function mergeCounts(serverCounts, records) {
    // Round 5: counters must EXACTLY equal the visible Log. Server
    // totals can come from a different ephemeral instance (larger or
    // smaller than the rows the user can see), so they are ignored for
    // counters; the merged record set is the single source of truth.
    return countsFromRecords(dedupeRecords(records || []));
  }

  // One derivation for counters + dashboard table + Log, so the three
  // can never disagree on any render path.
  function deriveScanView(records, dashboardLimit) {
    const rows = dedupeRecords(records || []);
    const limit = dashboardLimit == null ? 4 : Math.max(0, Number(dashboardLimit) || 0);
    return {
      records: rows,
      logRows: rows,
      dashboardRows: rows.slice(0, limit),
      counts: countsFromRecords(rows)
    };
  }

  function dailyActivity(records, range, now) {
    const days = range === 'monthly' ? 30 : 7;
    const end = now ? new Date(now) : new Date();
    const labels = [];
    const safe = [];
    const blocked = [];
    const flagged = [];
    const byDay = {};
    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate() - i));
      const key = d.toISOString().slice(0, 10);
      byDay[key] = { safe: 0, blocked: 0, flagged: 0 };
      labels.push(days === 7
        ? d.toLocaleDateString('en-US', { weekday: 'short', timeZone: 'UTC' })
        : d.toLocaleDateString('en-US', { month: 'short', day: '2-digit', timeZone: 'UTC' }));
    }
    (records || []).forEach(function (record) {
      const ts = parseScanDate(record.scan_date);
      const key = Number.isFinite(ts) ? new Date(ts).toISOString().slice(0, 10) : '';
      if (!byDay[key]) return;
      const cat = category(record);
      if (cat === 'safe') byDay[key].safe += 1;
      else if (cat === 'phishing') byDay[key].blocked += 1;
      else byDay[key].flagged += 1;
    });
    Object.keys(byDay).sort().forEach(function (key) {
      safe.push(byDay[key].safe);
      blocked.push(byDay[key].blocked);
      flagged.push(byDay[key].flagged);
    });
    return { labels: labels, safe: safe, blocked: blocked, flagged: flagged };
  }

  function mergeDailyActivity(serverDaily, records, range, now) {
    // Exact agreement with the visible Log (see mergeCounts).
    return dailyActivity(dedupeRecords(records || []), range, now);
  }

  return {
    STORAGE_PREFIX: STORAGE_PREFIX,
    HISTORY_CACHE_PREFIX: HISTORY_CACHE_PREFIX,
    MAX_RECORDS: MAX_RECORDS,
    ownerKey: ownerKey,
    storageKey: storageKey,
    recordFromResult: recordFromResult,
    loadRecords: loadRecords,
    saveRecords: saveRecords,
    rememberResult: rememberResult,
    clearRecords: clearRecords,
    isSameScan: isSameScan,
    mailboxIdentity: mailboxIdentity,
    parseScanDate: parseScanDate,
    normalizeScanDate: normalizeScanDate,
    mergeRecords: mergeRecords,
    dedupeRecords: dedupeRecords,
    deriveScanView: deriveScanView,
    normalizeHistoryRecord: normalizeHistoryRecord,
    loadCachedRecords: loadCachedRecords,
    cacheRecords: cacheRecords,
    clearCachedRecords: clearCachedRecords,
    category: category,
    countsFromRecords: countsFromRecords,
    mergeCounts: mergeCounts,
    dailyActivity: dailyActivity,
    mergeDailyActivity: mergeDailyActivity
  };
});
