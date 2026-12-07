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
  const MAX_RECORDS = 200;
  const MAX_SIGNALS = 20;

  function cleanString(value, maxLength) {
    return String(value == null ? '' : value).slice(0, maxLength || 500);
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
    const scanDate = cleanString(result.scan_date || nowIso || new Date().toISOString(), 80);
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
      technical_score: Number(result.technical_score) || 0,
      link_score: Number(result.link_score) || 0,
      ai_score: Number(result.ai_score) || 0,
      ai_summary: cleanString(result.ai_summary || '', 1000),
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
      technical_score: record.technical_score,
      link_score: record.link_score,
      ai_score: record.ai_score,
      ai_summary: record.ai_summary,
      indicators: record.indicators
    }, user, record.scan_date);
    return normalized;
  }

  function sortRecords(records) {
    return records.slice().sort(function (a, b) {
      const byDate = String(b.scan_date || '').localeCompare(String(a.scan_date || ''));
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
    if (!key || !storage) return;
    try { storage.removeItem(key); } catch (e) {}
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
    const ta = Date.parse(a || '');
    const tb = Date.parse(b || '');
    if (!Number.isFinite(ta) || !Number.isFinite(tb)) return false;
    return Math.abs(ta - tb) <= 10 * 60 * 1000;
  }

  function isSameScan(serverRecord, localRecord) {
    if (!serverRecord || !localRecord) return false;
    if (serverRecord.scan_uid && localRecord.scan_uid) {
      return String(serverRecord.scan_uid) === String(localRecord.scan_uid);
    }
    // Rows written before scan_uid existed: only treat a server row as the
    // same scan when its numeric id and the visible metadata/date all match.
    // Numeric ids alone can collide across ephemeral database instances.
    return localRecord.server_scan_id != null &&
      String(serverRecord.id) === String(localRecord.server_scan_id) &&
      compositeKey(serverRecord) === compositeKey(localRecord) &&
      datesClose(serverRecord.scan_date, localRecord.scan_date);
  }

  function mergeRecords(serverRecords, localRecords) {
    const server = Array.isArray(serverRecords) ? serverRecords.slice() : [];
    const localOnly = (Array.isArray(localRecords) ? localRecords : []).filter(function (local) {
      return !server.some(function (row) { return isSameScan(row, local); });
    });
    return sortRecords(server.concat(localOnly));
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
    const merged = countsFromRecords(records);
    const server = serverCounts || {};
    // History is capped and server stats may come from a different
    // ephemeral instance. Taking the per-category maximum preserves a
    // durable server's larger totals while never letting a stale/empty
    // instance hide records already visible in the merged Log.
    const phishing = Math.max(Number(server.phishing) || 0, merged.phishing);
    const suspicious = Math.max(Number(server.suspicious) || 0, merged.suspicious);
    const safe = Math.max(Number(server.safe) || 0, merged.safe);
    return {
      total: Math.max(Number(server.total) || 0, merged.total, phishing + suspicious + safe),
      phishing: phishing,
      suspicious: suspicious,
      safe: safe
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
      const key = String(record.scan_date || '').slice(0, 10);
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
    const localDaily = dailyActivity(records, range, now);
    if (!serverDaily || !Array.isArray(serverDaily.labels) ||
        serverDaily.labels.length !== localDaily.labels.length) {
      return localDaily;
    }
    function mergeSeries(serverSeries, localSeries) {
      return localSeries.map(function (value, i) {
        return Math.max(Number((serverSeries || [])[i]) || 0, value);
      });
    }
    return {
      labels: serverDaily.labels,
      safe: mergeSeries(serverDaily.safe, localDaily.safe),
      blocked: mergeSeries(serverDaily.blocked, localDaily.blocked),
      flagged: mergeSeries(serverDaily.flagged, localDaily.flagged)
    };
  }

  return {
    STORAGE_PREFIX: STORAGE_PREFIX,
    MAX_RECORDS: MAX_RECORDS,
    ownerKey: ownerKey,
    storageKey: storageKey,
    recordFromResult: recordFromResult,
    loadRecords: loadRecords,
    saveRecords: saveRecords,
    rememberResult: rememberResult,
    clearRecords: clearRecords,
    isSameScan: isSameScan,
    mergeRecords: mergeRecords,
    category: category,
    countsFromRecords: countsFromRecords,
    mergeCounts: mergeCounts,
    dailyActivity: dailyActivity,
    mergeDailyActivity: mergeDailyActivity
  };
});
