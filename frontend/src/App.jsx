import { useEffect, useMemo, useRef, useState } from "react";
import axios from "axios";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import "./App.css";

const API_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

const NAV = [
  ["overview", "Overview"],
  ["scanner", "Scanner"],
  ["history", "History"],
  ["model", "ML Lab"],
  ["settings", "Customize"],
];

const SCAN_STAGES = [
  "Submitting IP address",
  "Waiting for threat intelligence",
  "Building risk assessment",
  "Saving investigation record",
];

const SEVERITY_COLORS = {
  Low: "#66e3a4",
  Medium: "#ffd477",
  High: "#ffad72",
  Critical: "#ff7e8c",
};

const PREFS_KEY = "cybersentinel-preferences-v1";
const SEARCHES_KEY = "cybersentinel-saved-searches-v1";

function readStorage(key, fallback) {
  try {
    const value = localStorage.getItem(key);
    return value ? JSON.parse(value) : fallback;
  } catch {
    return fallback;
  }
}

function writeStorage(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // The app continues to work if browser storage is unavailable.
  }
}

function parseJson(value, fallback = {}) {
  if (!value) return fallback;
  if (typeof value === "object") return value;

  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function normalizeThreat(row) {
  const provider = parseJson(row.provider_evidence_json, {});
  const local = parseJson(row.local_evidence_json, {});

  return {
    ...row,
    providerEvidence: provider,
    localEvidence: local.local_analysis || {},
    riskBreakdown: local.risk_breakdown || [],
    tags: parseJson(row.tags_json, []),
  };
}

function scoreOf(row) {
  return Math.max(0, Math.min(100, Number(row?.risk_score) || 0));
}

function severityClass(severity = "Unknown") {
  return String(severity).toLowerCase();
}

function formatDate(value) {
  if (!value) return "Unknown";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Unknown";

  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function freshness(value) {
  if (!value) return "Unknown";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Unknown";

  const minutes = Math.max(0, (Date.now() - date.getTime()) / 60000);
  if (minutes < 2) return "Just checked";
  if (minutes < 60) return `${Math.floor(minutes)} min ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)} hr ago`;
  return `${Math.floor(minutes / 1440)} days ago`;
}

function RiskBreakdown({ factors = [] }) {
  if (!factors.length) {
    return <p className="muted">Detailed risk factors are unavailable.</p>;
  }

  return (
    <div className="factor-list">
      {factors.map((factor) => (
        <details className="factor-item" key={factor.key}>
          <summary>
            <span className="factor-name">{factor.label}</span>
            <span className="factor-points">
              {factor.available
                ? `${factor.points} / ${factor.maximum} pts`
                : "Unknown"}
            </span>
          </summary>
          <p>{factor.detail}</p>
        </details>
      ))}
    </div>
  );
}

function ThreatGlobe({ records }) {
  const locatedRecords = records.filter((record) => {
    if (record.latitude == null || record.longitude == null) return false;

    return (
      Number.isFinite(Number(record.latitude)) &&
      Number.isFinite(Number(record.longitude))
    );
  });

  // Center on the newest located assessment so its marker is visible.
  const centerLongitude = locatedRecords.length
    ? Number(locatedRecords[0].longitude)
    : 0;

  return (
    <section className="glass-panel globe-panel">
      <div className="panel-heading">
        <div>
          <span className="eyebrow">SOURCE LOCATIONS</span>
          <h2>Threat globe</h2>
          <p>IP locations are approximate, not exact device locations.</p>
        </div>
      </div>

      <div className="globe-stage">
        <svg
          className="threat-globe"
          viewBox="0 0 360 300"
          role="img"
          aria-label={
            locatedRecords.length
              ? `Globe showing ${locatedRecords.length} approximate source location(s)`
              : "Globe with no source-provided coordinates"
          }
        >
          <defs>
            <radialGradient id="globeFill" cx="35%" cy="30%">
              <stop offset="0%" stopColor="#234b68" />
              <stop offset="72%" stopColor="#10283c" />
              <stop offset="100%" stopColor="#0a1828" />
            </radialGradient>

            <linearGradient id="globeStroke" x1="0" x2="1" y1="0" y2="1">
              <stop offset="0%" stopColor="#71f2d1" stopOpacity=".75" />
              <stop offset="100%" stopColor="#79a9ff" stopOpacity=".28" />
            </linearGradient>

            <clipPath id="globeClip">
              <circle cx="180" cy="145" r="116" />
            </clipPath>
          </defs>

          <circle cx="180" cy="145" r="121" className="globe-halo" />

          <circle
            cx="180"
            cy="145"
            r="116"
            fill="url(#globeFill)"
            stroke="url(#globeStroke)"
            strokeWidth="1.5"
          />

          <g clipPath="url(#globeClip)" className="globe-grid">
            <ellipse cx="180" cy="145" rx="49" ry="116" />
            <ellipse cx="180" cy="145" rx="88" ry="116" />
            <ellipse cx="180" cy="145" rx="116" ry="41" />
            <ellipse cx="180" cy="145" rx="116" ry="79" />
            <path d="M64 145h232" />
            <path d="M180 29v232" />
          </g>

          <circle cx="180" cy="145" r="116" className="globe-scan" />

          {locatedRecords.map((record) => {
            const latitude = Number(record.latitude) * (Math.PI / 180);
            const longitudeDifference =
              Number(record.longitude) - centerLongitude;
            const wrappedLongitude =
              ((longitudeDifference + 540) % 360) - 180;
            const longitude = wrappedLongitude * (Math.PI / 180);

            const visibleHemisphere =
              Math.cos(latitude) * Math.cos(longitude);

            if (visibleHemisphere < 0) return null;

            const x =
              180 + 116 * Math.cos(latitude) * Math.sin(longitude);
            const y = 145 - 116 * Math.sin(latitude);

            return (
              <g
                key={record.id ?? `${record.latitude}-${record.longitude}`}
                className="globe-marker"
              >
                <circle cx={x} cy={y} r="9" className="globe-pulse" />
                <circle cx={x} cy={y} r="3.5" className="globe-pin" />
              </g>
            );
          })}
        </svg>

        <div className="globe-caption">
          {locatedRecords.length
            ? `${locatedRecords.length} approximate source location(s) shown.`
            : "No coordinates saved yet. Analyze a public IP after restarting the backend."}
        </div>
      </div>
    </section>
  );
}

function App() {
  const savedPreferences = readStorage(PREFS_KEY, {});
  const [activeView, setActiveView] = useState("overview");

  const [threats, setThreats] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [mlMetrics, setMlMetrics] = useState(null);
  const [apiOnline, setApiOnline] = useState(false);

  const [indicator, setIndicator] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [scanStage, setScanStage] = useState(-1);
  const [scanFailed, setScanFailed] = useState(false);
  const [error, setError] = useState("");

  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [sourceFilter, setSourceFilter] = useState("All");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [minRisk, setMinRisk] = useState("");
  const [maxRisk, setMaxRisk] = useState("");
  const [sortKey, setSortKey] = useState("created_at");
  const [sortDirection, setSortDirection] = useState("desc");

  const [savedSearches, setSavedSearches] = useState(() =>
    readStorage(SEARCHES_KEY, []),
  );
  const [savedSearchName, setSavedSearchName] = useState("");
  const [selectedForCompare, setSelectedForCompare] = useState([]);

  const [drawerRecord, setDrawerRecord] = useState(null);
  const [drawerNotes, setDrawerNotes] = useState("");
  const [drawerTags, setDrawerTags] = useState("");
  const [savingCase, setSavingCase] = useState(false);

  const [selectedHistoryIndex, setSelectedHistoryIndex] = useState(-1);
  const [toast, setToast] = useState("");

  const [preferences, setPreferences] = useState({
    hiddenWidgets: savedPreferences.hiddenWidgets || [],
    widgetOrder: savedPreferences.widgetOrder || [
      "summary",
      "analytics",
      "globe",
    ],
    compactMode: Boolean(savedPreferences.compactMode),
    accent: savedPreferences.accent || "mint",
    soundEnabled: Boolean(savedPreferences.soundEnabled),
    hapticsEnabled: Boolean(savedPreferences.hapticsEnabled),
  });

  const scannerInputRef = useRef(null);
  const scanTimerRef = useRef(null);
  const toastTimerRef = useRef(null);

  const accentColors = {
    mint: "#71f2d1",
    blue: "#79a9ff",
    violet: "#b49aff",
    coral: "#ff9d9d",
  };

  const notify = (message) => {
    setToast(message);
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToast(""), 2600);
  };

  const updatePreferences = (patch) => {
    setPreferences((current) => {
      const next =
        typeof patch === "function" ? patch(current) : { ...current, ...patch };
      writeStorage(PREFS_KEY, next);
      return next;
    });
  };

  const loadThreats = async () => {
    try {
      const response = await axios.get(`${API_URL}/threats`);
      const rows = Array.isArray(response.data) ? response.data : [];
      setThreats(rows.map(normalizeThreat));
      return rows;
    } catch (requestError) {
      console.error("Could not load threat history:", requestError);
      setThreats([]);
      return [];
    }
  };

  const loadAnalytics = async () => {
    try {
      const response = await axios.get(`${API_URL}/analytics`);
      setAnalytics(response.data);
    } catch (requestError) {
      console.error("Could not load analytics:", requestError);
      setAnalytics(null);
    }
  };

  const loadMlMetrics = async () => {
    try {
      const response = await axios.get(`${API_URL}/ml-metrics`);
      setMlMetrics(response.data);
    } catch (requestError) {
      console.error("Could not load model metrics:", requestError);
      setMlMetrics(null);
    }
  };

  const checkApi = async () => {
    try {
      await axios.get(`${API_URL}/health`);
      setApiOnline(true);
    } catch {
      setApiOnline(false);
    }
  };

  const refreshAll = async () => {
    await Promise.all([
      loadThreats(),
      loadAnalytics(),
      loadMlMetrics(),
      checkApi(),
    ]);
  };

  useEffect(() => {
    void refreshAll();

    return () => {
      if (scanTimerRef.current) clearInterval(scanTimerRef.current);
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    };
    // Load initial data once when the app opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const completionFeedback = () => {
    if (preferences.soundEnabled) {
      try {
        const AudioContextClass =
          window.AudioContext || window.webkitAudioContext;

        if (AudioContextClass) {
          const context = new AudioContextClass();
          const oscillator = context.createOscillator();
          const gain = context.createGain();

          oscillator.type = "sine";
          oscillator.frequency.value = 660;
          gain.gain.setValueAtTime(0.0001, context.currentTime);
          gain.gain.exponentialRampToValueAtTime(
            0.04,
            context.currentTime + 0.02,
          );
          gain.gain.exponentialRampToValueAtTime(
            0.0001,
            context.currentTime + 0.22,
          );

          oscillator.connect(gain);
          gain.connect(context.destination);
          oscillator.start();
          oscillator.stop(context.currentTime + 0.24);
          oscillator.onended = () => void context.close();
        }
      } catch {
        // Audio is optional.
      }
    }

    if (preferences.hapticsEnabled && "vibrate" in navigator) {
      navigator.vibrate(35);
    }
  };

  const analyzeThreat = async (event) => {
    event?.preventDefault();

    const ip = indicator.trim();

    if (!ip) {
      setError("Enter an IP address to begin.");
      return;
    }

    if (scanTimerRef.current) clearInterval(scanTimerRef.current);

    setLoading(true);
    setScanFailed(false);
    setScanStage(0);
    setError("");
    setResult(null);

    let stage = 0;
    scanTimerRef.current = setInterval(() => {
      stage = Math.min(stage + 1, SCAN_STAGES.length - 1);
      setScanStage(stage);
    }, 900);

    try {
      const response = await axios.post(`${API_URL}/analyze`, {
        indicator: ip,
      });

      setResult(response.data);
      setScanStage(SCAN_STAGES.length);
      setApiOnline(true);
      completionFeedback();

      await Promise.all([loadThreats(), loadAnalytics()]);
    } catch (requestError) {
      console.error("Analysis request failed:", requestError);
      setApiOnline(Boolean(requestError.response));
      setScanFailed(true);
      setError(
        requestError.response?.data?.detail ||
          "The analysis request failed. Check the backend and try again.",
      );
    } finally {
      if (scanTimerRef.current) {
        clearInterval(scanTimerRef.current);
        scanTimerRef.current = null;
      }

      setLoading(false);
      setTimeout(() => setScanStage(-1), 900);
    }
  };

  const sources = useMemo(
    () => [...new Set(threats.map((item) => item.source).filter(Boolean))].sort(),
    [threats],
  );

  const filteredThreats = useMemo(() => {
    const query = searchTerm.trim().toLowerCase();

    const filtered = threats.filter((item) => {
      const matchesSearch =
        !query || String(item.indicator || "").toLowerCase().includes(query);
      const matchesSeverity =
        severityFilter === "All" || item.severity === severityFilter;
      const matchesSource =
        sourceFilter === "All" || item.source === sourceFilter;

      const createdAt = item.created_at ? new Date(item.created_at) : null;
      const matchesFrom =
        !dateFrom ||
        (createdAt &&
          !Number.isNaN(createdAt.getTime()) &&
          createdAt >= new Date(`${dateFrom}T00:00:00`));
      const matchesTo =
        !dateTo ||
        (createdAt &&
          !Number.isNaN(createdAt.getTime()) &&
          createdAt <= new Date(`${dateTo}T23:59:59`));

      const score = scoreOf(item);
      const matchesMin = minRisk === "" || score >= Number(minRisk);
      const matchesMax = maxRisk === "" || score <= Number(maxRisk);

      return (
        matchesSearch &&
        matchesSeverity &&
        matchesSource &&
        matchesFrom &&
        matchesTo &&
        matchesMin &&
        matchesMax
      );
    });

    const direction = sortDirection === "asc" ? 1 : -1;

    return filtered.sort((a, b) => {
      if (sortKey === "risk_score") {
        return (scoreOf(a) - scoreOf(b)) * direction;
      }

      return String(a[sortKey] ?? "").localeCompare(
        String(b[sortKey] ?? ""),
        undefined,
        { numeric: true, sensitivity: "base" },
      ) * direction;
    });
  }, [
    threats,
    searchTerm,
    severityFilter,
    sourceFilter,
    dateFrom,
    dateTo,
    minRisk,
    maxRisk,
    sortKey,
    sortDirection,
  ]);

  const openHistoryDrawer = (row) => {
    const record = normalizeThreat(row);
    setDrawerRecord(record);
    setDrawerNotes(record.analyst_notes || "");
    setDrawerTags(Array.isArray(record.tags) ? record.tags.join(", ") : "");
  };

  const openResultDrawer = () => {
    if (!result) return;

    const provider = result.abuseipdb || {};
    const record = {
      id: result.threat_id,
      indicator: result.indicator,
      risk_score: result.risk_score,
      severity: result.severity,
      created_at: result.provider_checked_at,
      provider_checked_at: result.provider_checked_at,
      provider_window_days: result.provider_window_days,
      providerEvidence: provider,
      localEvidence: result.local_analysis || {},
      riskBreakdown: result.risk_breakdown || [],
      analyst_notes: "",
      tags: [],
      latitude: provider.latitude,
      longitude: provider.longitude,
    };

    setDrawerRecord(record);
    setDrawerNotes("");
    setDrawerTags("");
  };

  const saveCase = async () => {
    if (!drawerRecord?.id) return;

    const tags = drawerTags
      .split(",")
      .map((tag) => tag.trim())
      .filter(Boolean)
      .slice(0, 12);

    setSavingCase(true);

    try {
      await axios.patch(`${API_URL}/threats/${drawerRecord.id}/case`, {
        analyst_notes: drawerNotes,
        tags,
      });

      await loadThreats();
      setDrawerRecord((current) =>
        current ? { ...current, analyst_notes: drawerNotes, tags } : current,
      );
      notify("Notes and tags saved.");
    } catch (requestError) {
      console.error("Could not save notes:", requestError);
      notify("Could not save notes. Check that the updated backend is running.");
    } finally {
      setSavingCase(false);
    }
  };

  const filters = () => ({
    searchTerm,
    severityFilter,
    sourceFilter,
    dateFrom,
    dateTo,
    minRisk,
    maxRisk,
  });

  const saveSearch = () => {
    const name = savedSearchName.trim();

    if (!name) {
      notify("Enter a name for this saved search.");
      return;
    }

    const next = [
      ...savedSearches.filter((item) => item.name !== name),
      { name, filters: filters() },
    ];

    setSavedSearches(next);
    writeStorage(SEARCHES_KEY, next);
    setSavedSearchName("");
    notify("Search saved in this browser.");
  };

  const applySearch = (name) => {
    const saved = savedSearches.find((item) => item.name === name);
    if (!saved) return;

    const value = saved.filters || {};
    setSearchTerm(value.searchTerm || "");
    setSeverityFilter(value.severityFilter || "All");
    setSourceFilter(value.sourceFilter || "All");
    setDateFrom(value.dateFrom || "");
    setDateTo(value.dateTo || "");
    setMinRisk(value.minRisk || "");
    setMaxRisk(value.maxRisk || "");
  };

  const deleteSearch = (name) => {
    const next = savedSearches.filter((item) => item.name !== name);
    setSavedSearches(next);
    writeStorage(SEARCHES_KEY, next);
  };

  const toggleCompare = (id) => {
    setSelectedForCompare((current) =>
      current.includes(id)
        ? current.filter((value) => value !== id)
        : [...current, id],
    );
  };

  const compareRows = threats.filter((row) =>
    selectedForCompare.includes(row.id),
  );

  const toggleWidget = (widget) => {
    const hidden = new Set(preferences.hiddenWidgets);
    if (hidden.has(widget)) hidden.delete(widget);
    else hidden.add(widget);
    updatePreferences({ hiddenWidgets: [...hidden] });
  };

  const moveWidget = (widget, amount) => {
    const order = [...preferences.widgetOrder];
    const index = order.indexOf(widget);
    const target = index + amount;

    if (index < 0 || target < 0 || target >= order.length) return;

    [order[index], order[target]] = [order[target], order[index]];
    updatePreferences({ widgetOrder: order });
  };

  const copyText = async (value) => {
    if (!value) return;

    try {
      await navigator.clipboard.writeText(value);
      notify("Copied to clipboard.");
    } catch {
      notify("Clipboard access is unavailable in this browser.");
    }
  };

  useEffect(() => {
    const onKeyDown = (event) => {
      const target = event.target;
      const typing =
        target instanceof HTMLElement &&
        (target.isContentEditable ||
          ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName));

      if (event.key === "Escape") {
        setDrawerRecord(null);
        setActiveView((view) => (view === "comparison" ? "history" : view));
        return;
      }

      if (typing || event.ctrlKey || event.metaKey || event.altKey) return;

      if (event.key === "/") {
        event.preventDefault();
        setActiveView("scanner");
        setTimeout(() => scannerInputRef.current?.focus(), 80);
      }

      if (event.key === "1") setActiveView("overview");
      if (event.key === "2") setActiveView("scanner");
      if (event.key === "3") setActiveView("history");
      if (event.key === "4") setActiveView("model");

      if (activeView === "history" && filteredThreats.length) {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          setSelectedHistoryIndex((index) =>
            Math.min(index + 1, filteredThreats.length - 1),
          );
        }

        if (event.key === "ArrowUp") {
          event.preventDefault();
          setSelectedHistoryIndex((index) => Math.max(index - 1, 0),
          );
        }

        if (event.key === "Enter" && selectedHistoryIndex >= 0) {
          openHistoryDrawer(filteredThreats[selectedHistoryIndex]);
        }

        if (event.key.toLowerCase() === "c" && selectedHistoryIndex >= 0) {
          void copyText(filteredThreats[selectedHistoryIndex].indicator);
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeView, filteredThreats, selectedHistoryIndex]);

  const hiddenWidgets = preferences.hiddenWidgets;
  const widgetOrder = preferences.widgetOrder;
  const chartSeverity = analytics?.severity_distribution
    ? Object.entries(analytics.severity_distribution).map(([name, value]) => ({
        name,
        value,
      }))
    : [];
  const chartMl = analytics?.ml_predictions
    ? Object.entries(analytics.ml_predictions).map(([name, value]) => ({
        name,
        value,
      }))
    : [];
  const globeRecords = threats.filter(
    (row) => row.latitude != null && row.longitude != null,
  );
  const rootStyle = {
    "--accent": accentColors[preferences.accent] || accentColors.mint,
    "--mint": accentColors[preferences.accent] || accentColors.mint,
  };

  const provider = result?.abuseipdb || {};
  const riskScore = scoreOf(result);
  const drawerProvider =
    drawerRecord?.providerEvidence ||
    parseJson(drawerRecord?.provider_evidence_json, {});
  const drawerLocal =
    drawerRecord?.localEvidence ||
    parseJson(drawerRecord?.local_evidence_json, {}).local_analysis ||
    {};
  const drawerBreakdown =
    drawerRecord?.riskBreakdown ||
    parseJson(drawerRecord?.local_evidence_json, {}).risk_breakdown ||
    [];

  const timeline = drawerRecord
    ? threats
        .filter(
          (row) =>
            String(row.indicator).toLowerCase() ===
            String(drawerRecord.indicator).toLowerCase(),
        )
        .sort(
          (a, b) =>
            new Date(a.created_at || 0) - new Date(b.created_at || 0),
        )
    : [];

  return (
    <div className={`app ${preferences.compactMode ? "compact-mode" : ""}`} style={rootStyle}>
      <header className="header">
        <div className="brand-block">
          <h1>CyberSentinel</h1>
          <p>IP threat intelligence and risk workspace</p>
        </div>

        <nav className="top-nav" aria-label="Main navigation">
          {NAV.map(([id, label], index) => (
            <button
              key={id}
              type="button"
              className={`nav-button ${activeView === id ? "active" : ""}`}
              aria-current={activeView === id ? "page" : undefined}
              onClick={() => setActiveView(id)}
            >
              <span className="nav-number">0{index + 1}</span>
              {label}
            </button>
          ))}
        </nav>

        <div className={`status ${apiOnline ? "online" : "offline"}`}>
          <span className="status-dot" />
          {apiOnline ? "System Online" : "API Offline"}
        </div>
      </header>

      <main className="container">
        {activeView === "overview" && (
          <div className="view-page" key="overview">
            <div className="page-intro">
              <div>
                <span className="eyebrow">THREAT OPERATIONS</span>
                <h2>Security overview</h2>
                <p>Your saved investigations, risk signals, and source coverage.</p>
              </div>
              <button
                type="button"
                className="primary-button"
                onClick={() => setActiveView("scanner")}
              >
                Start an assessment <span aria-hidden="true">↗</span>
              </button>
            </div>

            {widgetOrder
              .filter((widget) => !hiddenWidgets.includes(widget))
              .map((widget) => {
                if (widget === "summary") {
                  const high = threats.filter(
                    (row) =>
                      row.severity === "High" || row.severity === "Critical",
                  ).length;

                  return (
                    <section className="stats" key={widget}>
                      <article className="stat-card">
                        <span>Total analyses</span>
                        <strong>{threats.length}</strong>
                        <small>Saved in SQLite</small>
                      </article>
                      <article className="stat-card danger">
                        <span>High / Critical</span>
                        <strong>{high}</strong>
                        <small>Review these first</small>
                      </article>
                      <article className="stat-card warning">
                        <span>Average risk</span>
                        <strong>{analytics?.average_risk_score ?? "—"}</strong>
                        <small>Out of 100</small>
                      </article>
                      <article className="stat-card safe">
                        <span>Backend status</span>
                        <strong>{apiOnline ? "Connected" : "Offline"}</strong>
                        <small>Health check</small>
                      </article>
                    </section>
                  );
                }

                if (widget === "analytics") {
                  return (
                    <section className="analytics-section glass-panel" key={widget}>
                      <div className="panel-heading">
                        <div>
                          <span className="eyebrow">PATTERNS &amp; SIGNALS</span>
                          <h2>Threat analytics</h2>
                          <p>Counts calculated from saved assessments.</p>
                        </div>
                        <button
                          type="button"
                          className="quiet-button"
                          onClick={() => void refreshAll()}
                        >
                          Refresh
                        </button>
                      </div>

                      {analytics ? (
                        <>
                          <div className="analytics-summary">
                            <article className="analytics-card">
                              <span>Average risk</span>
                              <strong>{analytics.average_risk_score ?? 0}</strong>
                              <small>/ 100</small>
                            </article>
                            <article className="analytics-card">
                              <span>Maximum risk</span>
                              <strong>{analytics.maximum_risk_score ?? 0}</strong>
                              <small>/ 100</small>
                            </article>
                            <article className="analytics-card">
                              <span>Minimum risk</span>
                              <strong>{analytics.minimum_risk_score ?? 0}</strong>
                              <small>/ 100</small>
                            </article>
                            <article className="analytics-card">
                              <span>High-risk events</span>
                              <strong>{analytics.high_risk_count ?? 0}</strong>
                              <small>High + Critical</small>
                            </article>
                          </div>

                          <div className="analytics-grid">
                            <article className="analytics-chart-card">
                              <div className="chart-header">
                                <h3>Severity distribution</h3>
                                <p>Assessments by severity.</p>
                              </div>
                              <ResponsiveContainer width="100%" height={260}>
                                <BarChart data={chartSeverity}>
                                  <CartesianGrid
                                    stroke="rgba(180,210,235,.1)"
                                    strokeDasharray="4 5"
                                    vertical={false}
                                  />
                                  <XAxis dataKey="name" />
                                  <YAxis allowDecimals={false} />
                                  <Tooltip />
                                  <Bar dataKey="value" radius={[8, 8, 0, 0]}>
                                    {chartSeverity.map((entry) => (
                                      <Cell
                                        key={entry.name}
                                        fill={SEVERITY_COLORS[entry.name] || "#79a9ff"}
                                      />
                                    ))}
                                  </Bar>
                                </BarChart>
                              </ResponsiveContainer>
                            </article>

                            <article className="analytics-chart-card">
                              <div className="chart-header">
                                <h3>Model predictions</h3>
                                <p>Saved predictions by severity.</p>
                              </div>
                              <ResponsiveContainer width="100%" height={260}>
                                <PieChart>
                                  <Pie
                                    data={chartMl}
                                    dataKey="value"
                                    nameKey="name"
                                    cx="50%"
                                    cy="50%"
                                    innerRadius={52}
                                    outerRadius={91}
                                    paddingAngle={3}
                                  >
                                    {chartMl.map((entry) => (
                                      <Cell
                                        key={entry.name}
                                        fill={SEVERITY_COLORS[entry.name] || "#79a9ff"}
                                      />
                                    ))}
                                  </Pie>
                                  <Tooltip />
                                </PieChart>
                              </ResponsiveContainer>
                            </article>
                          </div>
                        </>
                      ) : (
                        <div className="empty-state">
                          Analytics are unavailable. Check that the backend is running.
                        </div>
                      )}
                    </section>
                  );
                }

                if (widget === "globe") {
                  return <ThreatGlobe records={globeRecords} key={widget} />;
                }

                return null;
              })}

            <section className="shortcut-strip glass-panel">
              <span className="eyebrow">QUICK KEYS</span>
              <span><kbd>/</kbd> Scanner</span>
              <span><kbd>1</kbd> Overview</span>
              <span><kbd>2</kbd> Scanner</span>
              <span><kbd>3</kbd> History</span>
              <span><kbd>4</kbd> ML Lab</span>
            </section>
          </div>
        )}

        {activeView === "scanner" && (
          <div className="view-page" key="scanner">
            <div className="page-intro">
              <div>
                <span className="eyebrow">LIVE INVESTIGATION</span>
                <h2>IP intelligence scanner</h2>
                <p>Collect evidence and calculate a risk score for an IP.</p>
              </div>
            </div>

            <section className="search-card glass-panel">
              <form className="search-box" onSubmit={analyzeThreat}>
                <input
                  ref={scannerInputRef}
                  type="text"
                  inputMode="url"
                  autoComplete="off"
                  spellCheck="false"
                  maxLength={64}
                  aria-label="IP address to analyze"
                  placeholder="Enter an IP address, for example 8.8.8.8"
                  value={indicator}
                  onChange={(event) => setIndicator(event.target.value)}
                />
                <button className="primary-button" type="submit" disabled={loading}>
                  {loading ? "Analyzing…" : "Analyze IP"}
                </button>
              </form>

              <div className="scanner-hint">
                <span>Press <kbd>/</kbd> to focus this field.</span>
                <span>Lookup window: 90 days.</span>
              </div>

              {error && <div className="error" role="alert">{error}</div>}

              {loading && (
                <div className="scan-sequence" aria-live="polite">
                  <div className="scan-sequence-heading">
                    <span className="live-pulse" />
                    <div>
                      <strong>Assessment in progress</strong>
                      <small>
                        Stages are an activity indicator; the backend returns one
                        completed response.
                      </small>
                    </div>
                  </div>

                  <div className="scan-steps">
                    {SCAN_STAGES.map((stage, index) => {
                      const done = scanStage >= SCAN_STAGES.length;
                      const completed = done || index < scanStage;
                      const current = !done && index === scanStage;

                      return (
                        <div
                          key={stage}
                          className={`scan-step ${completed ? "complete" : ""} ${
                            current ? "current" : ""
                          }`}
                        >
                          <span className="scan-step-dot">
                            {completed ? "✓" : index + 1}
                          </span>
                          <span>{stage}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {scanFailed && (
                <div className="error" role="status">
                  The request failed before a complete assessment was returned.
                </div>
              )}
            </section>

            {result && (
              <section className="result-section">
                <div className="result-header">
                  <div>
                    <span className="eyebrow">ASSESSMENT RESULT</span>
                    <h2>{result.indicator || indicator}</h2>
                  </div>
                  <span className={`severity-badge ${severityClass(result.severity)}`}>
                    {result.severity || "Unknown"}
                  </span>
                </div>

                {result.classification === "INVALID" ? (
                  <div className="error" role="alert">
                    That is not a valid IP address. Check it and try again.
                  </div>
                ) : (
                  <>
                    <div className="overview">
                      <article className="metric-card">
                        <span>Risk score</span>
                        <strong>{riskScore}<small> / 100</small></strong>
                      </article>
                      <article className="metric-card">
                        <span>Severity</span>
                        <strong>{result.severity || "Unknown"}</strong>
                      </article>
                      <article className="metric-card">
                        <span>Backend confidence indicator</span>
                        <strong>{result.confidence ?? "—"}<small> / 100</small></strong>
                      </article>
                      <article className="metric-card">
                        <span>Classification</span>
                        <strong>{result.classification || "Unknown"}</strong>
                      </article>
                      <article className="metric-card">
                        <span>Model prediction</span>
                        <strong>{result.machine_learning?.prediction || "Unknown"}</strong>
                      </article>
                      <article className="metric-card">
                        <span>Model confidence</span>
                        <strong>{result.machine_learning?.confidence ?? "—"}<small>%</small></strong>
                      </article>
                    </div>

                    <div className="result-grid">
                      <section className="risk-gauge-card glass-panel">
                        <div className="panel-heading">
                          <div>
                            <span className="eyebrow">RISK INDEX</span>
                            <h2>Assessment score</h2>
                          </div>
                          <span className="freshness-chip">
                            {provider.success
                              ? freshness(result.provider_checked_at)
                              : "Provider status unknown"}
                          </span>
                        </div>

                        <div className="gauge-container">
                          <div
                            className={`risk-gauge ${severityClass(result.severity)}`}
                            style={{ "--risk": `${riskScore}%` }}
                            role="img"
                            aria-label={`Risk score ${riskScore} out of 100`}
                          >
                            <div className="gauge-inner">
                              <strong>{riskScore}</strong>
                              <span>/ 100</span>
                              <small>Risk score</small>
                            </div>
                          </div>
                          <div className="risk-scale">
                            <span>Low</span>
                            <span>Medium</span>
                            <span>High</span>
                            <span>Critical</span>
                          </div>
                        </div>

                        <p className="confidence-note">
                          The confidence value is a backend indicator, not a
                          calibrated probability.
                        </p>
                      </section>

                      <section className="glass-panel breakdown-panel">
                        <div className="panel-heading">
                          <div>
                            <span className="eyebrow">WHY THIS SCORE</span>
                            <h2>Risk breakdown</h2>
                          </div>
                        </div>
                        <RiskBreakdown factors={result.risk_breakdown || []} />
                      </section>
                    </div>

                    <section className="glass-panel evidence-summary">
                      <div className="panel-heading">
                        <div>
                          <span className="eyebrow">SOURCE EVIDENCE</span>
                          <h2>Freshness and lookup status</h2>
                        </div>
                        <button
                          type="button"
                          className="quiet-button"
                          onClick={openResultDrawer}
                        >
                          Open evidence
                        </button>
                      </div>

                      <div className="evidence-status-row">
                        <div>
                          <span>AbuseIPDB status</span>
                          <strong className={provider.success ? "good-text" : "unknown-text"}>
                            {provider.success ? "Available" : "Unknown"}
                          </strong>
                        </div>
                        <div>
                          <span>Location lookup</span>
                          <strong className={provider.geolocation?.success ? "good-text" : "unknown-text"}>
                            {provider.geolocation?.success ? "Coordinates returned" : "Unknown"}
                          </strong>
                        </div>
                        <div>
                          <span>Last report observed</span>
                          <strong>
                            {provider.success
                              ? formatDate(provider.last_reported_at)
                              : "Unknown"}
                          </strong>
                        </div>
                        <div>
                          <span>Geolocation source</span>
                          <strong>
                            {provider.geolocation?.success
                              ? provider.geolocation.source
                              : "Unknown"}
                          </strong>
                        </div>
                      </div>
                    </section>

                    <section className="glass-panel reasons-panel">
                      <div className="panel-heading">
                        <div>
                          <span className="eyebrow">ANALYST CONTEXT</span>
                          <h2>Assessment reasons</h2>
                        </div>
                      </div>
                      {result.reasons?.length ? (
                        <ul className="reasons">
                          {result.reasons.map((reason, index) => (
                            <li key={`${index}-${reason}`}>{reason}</li>
                          ))}
                        </ul>
                      ) : (
                        <p className="muted">No additional reasons were returned.</p>
                      )}
                    </section>
                  </>
                )}
              </section>
            )}
          </div>
        )}

        {activeView === "history" && (
          <div className="view-page" key="history">
            <div className="page-intro">
              <div>
                <span className="eyebrow">INVESTIGATION RECORDS</span>
                <h2>Threat history</h2>
                <p>Filter, compare, and open saved assessments.</p>
              </div>
              <span className="result-count">{filteredThreats.length} results</span>
            </div>

            <section className="history-card glass-panel">
              <div className="history-toolbar">
                <input
                  type="search"
                  placeholder="Search an IP address…"
                  aria-label="Search IP address"
                  value={searchTerm}
                  onChange={(event) => setSearchTerm(event.target.value)}
                />

                <select
                  aria-label="Filter by severity"
                  value={severityFilter}
                  onChange={(event) => setSeverityFilter(event.target.value)}
                >
                  <option value="All">All severities</option>
                  {["Low", "Medium", "High", "Critical"].map((value) => (
                    <option key={value} value={value}>{value}</option>
                  ))}
                </select>

                <select
                  aria-label="Filter by source"
                  value={sourceFilter}
                  onChange={(event) => setSourceFilter(event.target.value)}
                >
                  <option value="All">All sources</option>
                  {sources.map((value) => (
                    <option key={value} value={value}>{value}</option>
                  ))}
                </select>
              </div>

              <div className="advanced-filters">
                <label>
                  From
                  <input type="date" value={dateFrom} onChange={(event) => setDateFrom(event.target.value)} />
                </label>
                <label>
                  To
                  <input type="date" value={dateTo} onChange={(event) => setDateTo(event.target.value)} />
                </label>
                <label>
                  Minimum risk
                  <input type="number" min="0" max="100" value={minRisk} onChange={(event) => setMinRisk(event.target.value)} />
                </label>
                <label>
                  Maximum risk
                  <input type="number" min="0" max="100" value={maxRisk} onChange={(event) => setMaxRisk(event.target.value)} />
                </label>
                <button
                  type="button"
                  className="quiet-button"
                  onClick={() => {
                    setSearchTerm("");
                    setSeverityFilter("All");
                    setSourceFilter("All");
                    setDateFrom("");
                    setDateTo("");
                    setMinRisk("");
                    setMaxRisk("");
                  }}
                >
                  Clear filters
                </button>
              </div>

              <div className="saved-search-row">
                <input
                  value={savedSearchName}
                  onChange={(event) => setSavedSearchName(event.target.value)}
                  placeholder="Name this filter set"
                  aria-label="Saved search name"
                />
                <button type="button" className="quiet-button" onClick={saveSearch}>
                  Save search
                </button>
                <select
                  aria-label="Load saved search"
                  defaultValue=""
                  onChange={(event) => applySearch(event.target.value)}
                >
                  <option value="" disabled>Saved searches</option>
                  {savedSearches.map((item) => (
                    <option key={item.name} value={item.name}>{item.name}</option>
                  ))}
                </select>
                {savedSearches.length > 0 && (
                  <button
                    type="button"
                    className="quiet-button"
                    onClick={() => deleteSearch(savedSearches[savedSearches.length - 1].name)}
                  >
                    Remove last
                  </button>
                )}
              </div>

              <div className="compare-toolbar">
                <span>{selectedForCompare.length} selected for comparison</span>
                <div>
                  <button
                    type="button"
                    className="quiet-button"
                    disabled={selectedForCompare.length < 2}
                    onClick={() => setActiveView("comparison")}
                  >
                    Compare selected
                  </button>
                  <button
                    type="button"
                    className="quiet-button"
                    onClick={() => void loadThreats()}
                  >
                    Refresh
                  </button>
                </div>
              </div>

              <div className="table-wrapper">
                <table className="history-table">
                  <thead>
                    <tr>
                      <th>Select</th>
                      <th>
                        <button type="button" onClick={() => {
                          setSortKey("indicator");
                          setSortDirection((value) => value === "asc" ? "desc" : "asc");
                        }}>
                          IP address ↕
                        </button>
                      </th>
                      <th>
                        <button type="button" onClick={() => {
                          setSortKey("risk_score");
                          setSortDirection((value) => value === "asc" ? "desc" : "asc");
                        }}>
                          Risk ↕
                        </button>
                      </th>
                      <th>Severity</th>
                      <th>Tags</th>
                      <th>
                        <button type="button" onClick={() => {
                          setSortKey("created_at");
                          setSortDirection((value) => value === "asc" ? "desc" : "asc");
                        }}>
                          Analyzed ↕
                        </button>
                      </th>
                      <th>Details</th>
                    </tr>
                  </thead>

                  <tbody>
                    {filteredThreats.map((row, index) => (
                      <tr
                        key={row.id}
                        className={selectedHistoryIndex === index ? "keyboard-selected" : ""}
                        onMouseEnter={() => setSelectedHistoryIndex(index)}
                      >
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Select ${row.indicator} for comparison`}
                            checked={selectedForCompare.includes(row.id)}
                            onChange={() => toggleCompare(row.id)}
                          />
                        </td>
                        <td className="indicator">{row.indicator}</td>
                        <td>{scoreOf(row)} / 100</td>
                        <td>
                          <span className={`table-severity ${severityClass(row.severity)}`}>
                            {row.severity || "Unknown"}
                          </span>
                        </td>
                        <td>
                          <div className="tag-list">
                            {(row.tags || []).map((tag) => (
                              <span className="tag" key={tag}>{tag}</span>
                            ))}
                          </div>
                        </td>
                        <td>{formatDate(row.created_at)}</td>
                        <td>
                          <button
                            type="button"
                            className="text-button"
                            onClick={() => openHistoryDrawer(row)}
                          >
                            Open
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {!filteredThreats.length && (
                <div className="empty-state">
                  No assessments match these filters.
                </div>
              )}

              <p className="keyboard-hint">
                Keyboard: ↑/↓ select · Enter opens · C copies IP · Esc closes
              </p>
            </section>
          </div>
        )}

        {activeView === "comparison" && (
          <div className="view-page" key="comparison">
            <div className="page-intro">
              <div>
                <span className="eyebrow">SIDE-BY-SIDE REVIEW</span>
                <h2>IP comparison</h2>
                <p>Compare saved risk scores and provider evidence.</p>
              </div>
              <button
                type="button"
                className="quiet-button"
                onClick={() => setActiveView("history")}
              >
                Back to history
              </button>
            </div>

            {compareRows.length < 2 ? (
              <div className="empty-state glass-panel">
                Select at least two records in History, then choose Compare selected.
              </div>
            ) : (
              <section className="comparison-grid">
                {compareRows.map((row) => (
                  <article className="glass-panel comparison-card" key={row.id}>
                    <div className="panel-heading">
                      <div>
                        <span className="eyebrow">ASSESSMENT #{row.id}</span>
                        <h2>{row.indicator}</h2>
                      </div>
                      <span className={`severity-badge ${severityClass(row.severity)}`}>
                        {row.severity}
                      </span>
                    </div>

                    <dl className="comparison-facts">
                      <div><dt>Risk score</dt><dd>{scoreOf(row)} / 100</dd></div>
                      <div><dt>Model prediction</dt><dd>{row.ml_prediction || "Unknown"}</dd></div>
                      <div><dt>Abuse confidence</dt><dd>{row.providerEvidence?.abuse_confidence_score ?? "Unknown"}</dd></div>
                      <div><dt>Reports</dt><dd>{row.providerEvidence?.total_reports ?? "Unknown"}</dd></div>
                      <div><dt>Tor</dt><dd>{row.providerEvidence?.is_tor == null ? "Unknown" : row.providerEvidence.is_tor ? "Yes" : "No"}</dd></div>
                      <div><dt>Location</dt><dd>{row.latitude != null && row.longitude != null ? "Coordinates available" : "Unknown"}</dd></div>
                      <div><dt>Analyzed</dt><dd>{formatDate(row.created_at)}</dd></div>
                    </dl>

                    <button type="button" className="quiet-button" onClick={() => openHistoryDrawer(row)}>
                      Open evidence
                    </button>
                  </article>
                ))}
              </section>
            )}
          </div>
        )}

        {activeView === "model" && (
          <div className="view-page" key="model">
            <div className="page-intro">
              <div>
                <span className="eyebrow">MODEL INSPECTION</span>
                <h2>ML Lab</h2>
                <p>Metrics returned by the backend evaluation endpoint.</p>
              </div>
              <button type="button" className="quiet-button" onClick={() => void loadMlMetrics()}>
                Refresh metrics
              </button>
            </div>

            {mlMetrics ? (
              <section className="ml-section glass-panel">
                <div className="ml-metrics-grid">
                  {[
                    ["Accuracy", mlMetrics.accuracy],
                    ["Precision", mlMetrics.precision],
                    ["Recall", mlMetrics.recall],
                    ["F1 score", mlMetrics.f1_score],
                  ].map(([label, value]) => (
                    <article className="ml-card" key={label}>
                      <span>{label}</span>
                      <strong>{value}%</strong>
                    </article>
                  ))}
                </div>

                <div className="dataset-info">
                  <div><span>Total dataset</span><strong>{mlMetrics.total_samples}</strong></div>
                  <div><span>Training samples</span><strong>{mlMetrics.training_samples}</strong></div>
                  <div><span>Testing samples</span><strong>{mlMetrics.testing_samples}</strong></div>
                  <div><span>Algorithm</span><strong>Random Forest</strong></div>
                </div>

                <section className="confusion-section">
                  <div className="panel-heading">
                    <div>
                      <h2>Confusion matrix</h2>
                      <p>Rows are actual labels; columns are predictions.</p>
                    </div>
                  </div>

                  <div className="confusion-wrapper">
                    <table className="confusion-table">
                      <thead>
                        <tr>
                          <th>Actual / predicted</th>
                          {(mlMetrics.class_labels || []).map((label) => (
                            <th key={label}>{label}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {(mlMetrics.confusion_matrix || []).map((row, rowIndex) => (
                          <tr key={rowIndex}>
                            <th>{mlMetrics.class_labels?.[rowIndex] || "Class"}</th>
                            {row.map((value, columnIndex) => (
                              <td
                                key={columnIndex}
                                className={rowIndex === columnIndex ? "matrix-correct" : "matrix-error"}
                              >
                                {value}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <p className="muted">
                    These are backend-reported metrics; this page does not independently validate the training data.
                  </p>
                </section>
              </section>
            ) : (
              <div className="empty-state glass-panel">
                Metrics are unavailable. Check the backend and refresh.
              </div>
            )}
          </div>
        )}

        {activeView === "settings" && (
          <div className="view-page" key="settings">
            <div className="page-intro">
              <div>
                <span className="eyebrow">WORKSPACE PREFERENCES</span>
                <h2>Customize your dashboard</h2>
                <p>Display preferences are saved in this browser.</p>
              </div>
            </div>

            <section className="settings-grid">
              <article className="glass-panel settings-card">
                <span className="eyebrow">OVERVIEW CARDS</span>
                <h2>Show or hide panels</h2>
                {[
                  ["summary", "Summary cards"],
                  ["analytics", "Threat analytics"],
                  ["globe", "Threat globe"],
                ].map(([id, label]) => (
                  <label className="setting-row" key={id}>
                    <span>{label}</span>
                    <input
                      type="checkbox"
                      checked={!hiddenWidgets.includes(id)}
                      onChange={() => toggleWidget(id)}
                    />
                  </label>
                ))}
              </article>

              <article className="glass-panel settings-card">
                <span className="eyebrow">LAYOUT</span>
                <h2>Density and order</h2>
                <label className="setting-row">
                  <span>Compact mode</span>
                  <input
                    type="checkbox"
                    checked={preferences.compactMode}
                    onChange={(event) =>
                      updatePreferences({ compactMode: event.target.checked })
                    }
                  />
                </label>

                <p className="muted">Reorder overview panels:</p>
                {widgetOrder.map((widget, index) => (
                  <div className="order-row" key={widget}>
                    <span>{widget}</span>
                    <div>
                      <button
                        type="button"
                        className="quiet-button"
                        disabled={index === 0}
                        onClick={() => moveWidget(widget, -1)}
                        aria-label={`Move ${widget} up`}
                      >
                        ↑
                      </button>
                      <button
                        type="button"
                        className="quiet-button"
                        disabled={index === widgetOrder.length - 1}
                        onClick={() => moveWidget(widget, 1)}
                        aria-label={`Move ${widget} down`}
                      >
                        ↓
                      </button>
                    </div>
                  </div>
                ))}
              </article>

              <article className="glass-panel settings-card">
                <span className="eyebrow">ACCENT COLOR</span>
                <h2>Choose a glow</h2>
                <div className="accent-options">
                  {Object.entries(accentColors).map(([name, color]) => (
                    <button
                      key={name}
                      type="button"
                      className={`accent-swatch ${preferences.accent === name ? "selected" : ""}`}
                      style={{ "--swatch": color }}
                      aria-label={`Use ${name} accent`}
                      onClick={() => updatePreferences({ accent: name })}
                    />
                  ))}
                </div>
              </article>

              <article className="glass-panel settings-card">
                <span className="eyebrow">FEEDBACK</span>
                <h2>Optional completion cues</h2>
                <label className="setting-row">
                  <span>Soft sound (off by default)</span>
                  <input
                    type="checkbox"
                    checked={preferences.soundEnabled}
                    onChange={(event) =>
                      updatePreferences({ soundEnabled: event.target.checked })
                    }
                  />
                </label>
                <label className="setting-row">
                  <span>Haptic vibration (off by default)</span>
                  <input
                    type="checkbox"
                    checked={preferences.hapticsEnabled}
                    onChange={(event) =>
                      updatePreferences({ hapticsEnabled: event.target.checked })
                    }
                  />
                </label>
                <p className="muted">
                  Device and browser support vary. Reduced-motion settings are respected.
                </p>
              </article>
            </section>
          </div>
        )}
      </main>

      <footer className="app-footer">
        CyberSentinel <span>·</span> IP threat intelligence workspace
      </footer>

      {drawerRecord && (
        <>
          <button
            type="button"
            className="drawer-backdrop"
            aria-label="Close evidence drawer"
            onClick={() => setDrawerRecord(null)}
          />

          <aside
            className="evidence-drawer"
            role="dialog"
            aria-modal="true"
            aria-labelledby="drawer-title"
          >
            <div className="drawer-header">
              <div>
                <span className="eyebrow">INVESTIGATION EVIDENCE</span>
                <h2 id="drawer-title">{drawerRecord.indicator}</h2>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => setDrawerRecord(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>

            <div className="drawer-actions">
              <button
                type="button"
                className="quiet-button"
                onClick={() => void copyText(drawerRecord.indicator)}
              >
                Copy IP
              </button>
              <span className={`severity-badge ${severityClass(drawerRecord.severity)}`}>
                {drawerRecord.severity || "Unknown"}
              </span>
            </div>

            <div className="drawer-facts">
              <div><span>Risk score</span><strong>{scoreOf(drawerRecord)} / 100</strong></div>
              <div><span>Assessment time</span><strong>{formatDate(drawerRecord.created_at)}</strong></div>
              <div><span>AbuseIPDB status</span><strong>{drawerProvider.success ? "Available" : "Unknown"}</strong></div>
              <div><span>Provider checked</span><strong>{drawerProvider.success ? freshness(drawerRecord.provider_checked_at) : "Unknown"}</strong></div>
              <div><span>Lookup window</span><strong>{drawerProvider.success ? `${drawerRecord.provider_window_days || 90} days` : "Unknown"}</strong></div>
              <div><span>Last report observed</span><strong>{drawerProvider.success ? formatDate(drawerProvider.last_reported_at) : "Unknown"}</strong></div>
              <div><span>Location source</span><strong>{drawerProvider.geolocation?.success ? drawerProvider.geolocation.source : "Unknown"}</strong></div>
              <div><span>Approximate location</span><strong>{drawerRecord.latitude != null && drawerRecord.longitude != null ? `${drawerRecord.latitude}, ${drawerRecord.longitude}` : "Unknown"}</strong></div>
            </div>

            <section className="drawer-section">
              <h3>Risk factors</h3>
              <RiskBreakdown factors={drawerBreakdown} />
            </section>

            <section className="drawer-section">
              <h3>Provider evidence</h3>
              {drawerProvider.success ? (
                <div className="info">
                  <p><span>Abuse confidence</span><strong>{drawerProvider.abuse_confidence_score ?? "Unknown"}</strong></p>
                  <p><span>Total reports</span><strong>{drawerProvider.total_reports ?? "Unknown"}</strong></p>
                  <p><span>Country</span><strong>{drawerProvider.country || "Unknown"}</strong></p>
                  <p><span>ISP</span><strong>{drawerProvider.isp || "Unknown"}</strong></p>
                  <p><span>Usage type</span><strong>{drawerProvider.usage_type || "Unknown"}</strong></p>
                  <p><span>Tor</span><strong>{drawerProvider.is_tor == null ? "Unknown" : drawerProvider.is_tor ? "Yes" : "No"}</strong></p>
                </div>
              ) : (
                <p className="muted">Provider evidence is unavailable.</p>
              )}
              {drawerProvider.geolocation?.success && (
                <p className="muted">
                  Approximate location:{" "}
                  {[drawerProvider.geolocation.city, drawerProvider.geolocation.region, drawerProvider.geolocation.country]
                    .filter(Boolean)
                    .join(", ")}
                </p>
              )}
            </section>

            <section className="drawer-section">
              <h3>Investigation timeline</h3>
              <div className="timeline">
                {timeline.length ? (
                  timeline.map((row) => (
                    <div className="timeline-item" key={row.id}>
                      <span className="timeline-dot" />
                      <div>
                        <strong>{formatDate(row.created_at)}</strong>
                        <p>Risk {scoreOf(row)} / 100 · {row.severity || "Unknown"}</p>
                      </div>
                    </div>
                  ))
                ) : (
                  <p className="muted">No earlier saved checks for this IP.</p>
                )}

                {drawerProvider.last_reported_at && (
                  <div className="timeline-item">
                    <span className="timeline-dot source-dot" />
                    <div>
                      <strong>{formatDate(drawerProvider.last_reported_at)}</strong>
                      <p>Last report time supplied by the provider.</p>
                    </div>
                  </div>
                )}
              </div>
            </section>

            <section className="drawer-section">
              <h3>Analyst notes</h3>
              <textarea
                rows={5}
                maxLength={5000}
                value={drawerNotes}
                onChange={(event) => setDrawerNotes(event.target.value)}
                placeholder="Add investigation context…"
              />

              <label className="field-label" htmlFor="drawer-tags">
                Tags (comma separated)
              </label>
              <input
                id="drawer-tags"
                value={drawerTags}
                onChange={(event) => setDrawerTags(event.target.value)}
                placeholder="phishing, review, watchlist"
              />

              <button
                type="button"
                className="primary-button save-case-button"
                disabled={savingCase || !drawerRecord.id}
                onClick={() => void saveCase()}
              >
                {savingCase ? "Saving…" : "Save notes and tags"}
              </button>

              {!drawerRecord.id && (
                <p className="muted">Save notes from a stored history record.</p>
              )}
            </section>
          </aside>
        </>
      )}

      {toast && <div className="toast-message" role="status">{toast}</div>}
    </div>
  );
}

export default App;