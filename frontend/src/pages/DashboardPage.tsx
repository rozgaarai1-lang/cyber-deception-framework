import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  Shield,
  Users,
  Server,
  Radio,
  ShieldBan,
  TrendingUp,
  Activity,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBadge } from "@/components/shared/SeverityBadge";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

// --- Types ---

interface Alert {
  id: string;
  title: string;
  severity: string;
  status: string;
  correlation_rule: string;
  attacker_id: string | null;
  created_at: string;
}

interface Incident {
  id: string;
  title: string;
  severity: string;
  status: string;
  alert_ids: string[];
  created_at: string;
}

interface Attacker {
  id: string;
  ip_address: string;
  threat_score: number;
  total_events: number;
  geo_country: string | null;
  ttps: Array<{ mitre_id?: string; name?: string }>;
  is_known_malicious: boolean;
  last_seen: string;
}

interface SIEMConnector {
  id: string;
  name: string;
  connector_type: string;
  enabled: boolean;
  health_status: string;
}

// --- Helpers ---

function countBy<T>(items: T[], key: (item: T) => string): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of items) {
    const k = key(item);
    counts[k] = (counts[k] || 0) + 1;
  }
  return counts;
}

function SeverityBar({ counts, total }: { counts: Record<string, number>; total: number }) {
  if (total === 0) return <div className="h-3 rounded-full bg-muted" />;
  const order = ["critical", "high", "medium", "low"];
  const colors: Record<string, string> = {
    critical: "bg-red-600",
    high: "bg-orange-500",
    medium: "bg-yellow-500",
    low: "bg-gray-500",
  };
  return (
    <div className="flex h-3 rounded-full overflow-hidden">
      {order.map((sev) => {
        const pct = ((counts[sev] || 0) / total) * 100;
        if (pct === 0) return null;
        return (
          <div
            key={sev}
            className={`${colors[sev]} transition-all`}
            style={{ width: `${pct}%` }}
            title={`${sev}: ${counts[sev]}`}
          />
        );
      })}
    </div>
  );
}

function ThreatScoreBar({ score }: { score: number }) {
  const pct = Math.round(score * 100);
  const color =
    score >= 0.8 ? "bg-red-600" : score >= 0.6 ? "bg-orange-500" : score >= 0.3 ? "bg-yellow-500" : "bg-gray-500";
  return (
    <div className="flex items-center gap-2">
      <div className="h-2 w-20 rounded-full bg-muted overflow-hidden">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-xs text-muted-foreground">{pct}%</span>
    </div>
  );
}

// --- Stat Card ---

function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  color,
  onClick,
}: {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: typeof AlertTriangle;
  color: string;
  onClick?: () => void;
}) {
  return (
    <Card
      className={`${onClick ? "cursor-pointer hover:bg-muted/30 transition-colors" : ""}`}
      onClick={onClick}
    >
      <CardContent className="p-6">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-sm text-muted-foreground">{title}</p>
            <p className="text-3xl font-bold mt-1">{value}</p>
            {subtitle && <p className="text-xs text-muted-foreground mt-1">{subtitle}</p>}
          </div>
          <div className={`rounded-lg p-3 ${color}`}>
            <Icon className="h-6 w-6 text-white" />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// --- Main Dashboard ---

export function DashboardPage() {
  const navigate = useNavigate();

  const { data: alerts, isLoading: loadingAlerts } = useQuery<Alert[]>({
    queryKey: ["alerts"],
    queryFn: async () => (await api.get("/alerts")).data,
  });

  const { data: incidents, isLoading: loadingIncidents } = useQuery<Incident[]>({
    queryKey: ["incidents"],
    queryFn: async () => (await api.get("/incidents")).data,
  });

  const { data: attackers, isLoading: loadingAttackers } = useQuery<Attacker[]>({
    queryKey: ["attackers"],
    queryFn: async () => (await api.get("/attackers")).data,
  });

  const { data: connectors, isLoading: loadingConnectors } = useQuery<SIEMConnector[]>({
    queryKey: ["siem-connectors"],
    queryFn: async () => (await api.get("/siem/connectors")).data,
  });

  const isLoading = loadingAlerts || loadingIncidents || loadingAttackers || loadingConnectors;

  const openAlerts = alerts?.filter((a) => a.status === "open") ?? [];
  const activeIncidents = incidents?.filter((i) => i.status !== "resolved") ?? [];
  const criticalAlerts = alerts?.filter((a) => a.severity === "critical" && a.status !== "resolved") ?? [];
  const sevCounts = countBy(alerts ?? [], (a) => a.severity);
  const statusCounts = countBy(alerts ?? [], (a) => a.status);
  const enabledConnectors = connectors?.filter((c) => c.enabled) ?? [];
  const healthyConnectors = enabledConnectors.filter((c) => c.health_status === "healthy");
  const topAttackers = [...(attackers ?? [])].sort((a, b) => b.threat_score - a.threat_score).slice(0, 5);
  const recentAlerts = [...(alerts ?? [])].sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()).slice(0, 8);

  if (isLoading) {
    return (
      <div className="space-y-6">
        <h1 className="text-2xl font-bold tracking-tight">Dashboard</h1>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Card key={i}><CardContent className="p-6"><Skeleton className="h-20 w-full" /></CardContent></Card>
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Card><CardContent className="p-6"><Skeleton className="h-64 w-full" /></CardContent></Card>
          <Card><CardContent className="p-6"><Skeleton className="h-64 w-full" /></CardContent></Card>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Dashboard</h1>
          <p className="text-sm text-muted-foreground">Cyber Deception Framework — Operational Overview</p>
        </div>
        {criticalAlerts.length > 0 && (
          <div
            className="flex items-center gap-2 rounded-lg bg-red-600/20 border border-red-600/50 px-4 py-2 cursor-pointer hover:bg-red-600/30 transition-colors"
            onClick={() => navigate("/alerts?severity=critical")}
          >
            <AlertTriangle className="h-4 w-4 text-red-500" />
            <span className="text-sm font-medium text-red-400">
              {criticalAlerts.length} critical alert{criticalAlerts.length !== 1 ? "s" : ""}
            </span>
          </div>
        )}
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Open Alerts"
          value={openAlerts.length}
          subtitle={`${alerts?.length ?? 0} total`}
          icon={AlertTriangle}
          color="bg-orange-600"
          onClick={() => navigate("/alerts")}
        />
        <StatCard
          title="Active Incidents"
          value={activeIncidents.length}
          subtitle={`${incidents?.length ?? 0} total`}
          icon={Shield}
          color="bg-red-600"
          onClick={() => navigate("/incidents")}
        />
        <StatCard
          title="Threat Actors"
          value={attackers?.length ?? 0}
          subtitle={`${attackers?.filter((a) => a.is_known_malicious).length ?? 0} known malicious`}
          icon={Users}
          color="bg-purple-600"
          onClick={() => navigate("/attackers")}
        />
        <StatCard
          title="SIEM Connectors"
          value={`${healthyConnectors.length}/${enabledConnectors.length}`}
          subtitle="healthy / enabled"
          icon={Radio}
          color="bg-blue-600"
          onClick={() => navigate("/siem")}
        />
      </div>

      {/* Alert Severity Breakdown */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base font-medium flex items-center gap-2">
            <Activity className="h-4 w-4 text-muted-foreground" />
            Alert Distribution
          </CardTitle>
        </CardHeader>
        <CardContent>
          <SeverityBar counts={sevCounts} total={alerts?.length ?? 0} />
          <div className="flex items-center justify-between mt-3">
            {["critical", "high", "medium", "low"].map((sev) => (
              <div key={sev} className="flex items-center gap-2">
                <SeverityBadge severity={sev} />
                <span className="text-sm text-muted-foreground">{sevCounts[sev] || 0}</span>
              </div>
            ))}
          </div>
          <div className="flex items-center gap-4 mt-4 pt-3 border-t border-border">
            {["open", "acknowledged", "resolved", "false_positive"].map((st) => (
              <div key={st} className="flex items-center gap-2">
                <StatusBadge status={st} />
                <span className="text-sm text-muted-foreground">{statusCounts[st] || 0}</span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Two-column: Top Threats + Recent Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top Threat Actors */}
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-medium flex items-center gap-2">
                <TrendingUp className="h-4 w-4 text-muted-foreground" />
                Top Threat Actors
              </CardTitle>
              <button
                onClick={() => navigate("/attackers")}
                className="text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                View all
              </button>
            </div>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              {topAttackers.length === 0 && (
                <p className="text-sm text-muted-foreground text-center py-4">No threat actors detected</p>
              )}
              {topAttackers.map((attacker) => (
                <div
                  key={attacker.id}
                  className="flex items-center justify-between rounded-lg p-3 bg-muted/30 hover:bg-muted/50 cursor-pointer transition-colors"
                  onClick={() => navigate(`/attackers/${attacker.id}`)}
                >
                  <div className="flex items-center gap-3">
                    <div className="flex items-center justify-center h-8 w-8 rounded-full bg-muted text-xs font-mono">
                      {attacker.geo_country || "??"}
                    </div>
                    <div>
                      <p className="text-sm font-mono font-medium">{attacker.ip_address}</p>
                      <p className="text-xs text-muted-foreground">
                        {attacker.total_events} events
                        {attacker.ttps.length > 0 && ` \u00b7 ${attacker.ttps.length} TTPs`}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    {attacker.is_known_malicious && (
                      <span className="text-xs px-2 py-0.5 rounded bg-red-600/20 text-red-400 border border-red-600/30">
                        malicious
                      </span>
                    )}
                    <ThreatScoreBar score={attacker.threat_score} />
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Recent Alerts */}
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-medium flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-muted-foreground" />
                Recent Alerts
              </CardTitle>
              <button
                onClick={() => navigate("/alerts")}
                className="text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                View all
              </button>
            </div>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {recentAlerts.length === 0 && (
                <p className="text-sm text-muted-foreground text-center py-4">No alerts yet</p>
              )}
              {recentAlerts.map((alert) => (
                <div
                  key={alert.id}
                  className="flex items-center justify-between rounded-lg p-3 bg-muted/30 hover:bg-muted/50 cursor-pointer transition-colors"
                  onClick={() => navigate(`/alerts/${alert.id}`)}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <SeverityBadge severity={alert.severity} />
                    <p className="text-sm truncate">{alert.title}</p>
                  </div>
                  <div className="flex items-center gap-3 flex-shrink-0">
                    <StatusBadge status={alert.status} />
                    <span className="text-xs text-muted-foreground whitespace-nowrap">
                      <TimeAgo date={alert.created_at} />
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Active Incidents */}
      {activeIncidents.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-medium flex items-center gap-2">
                <Shield className="h-4 w-4 text-muted-foreground" />
                Active Incidents
              </CardTitle>
              <button
                onClick={() => navigate("/incidents")}
                className="text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                View all
              </button>
            </div>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {activeIncidents.slice(0, 6).map((inc) => (
                <div
                  key={inc.id}
                  className="rounded-lg border border-border p-4 hover:bg-muted/30 cursor-pointer transition-colors"
                  onClick={() => navigate(`/incidents/${inc.id}`)}
                >
                  <div className="flex items-center justify-between mb-2">
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                  </div>
                  <p className="text-sm font-medium truncate">{inc.title}</p>
                  <p className="text-xs text-muted-foreground mt-1">
                    {inc.alert_ids.length} alert{inc.alert_ids.length !== 1 ? "s" : ""} &middot; <TimeAgo date={inc.created_at} />
                  </p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* SIEM Connector Health */}
      {connectors && connectors.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base font-medium flex items-center gap-2">
              <Radio className="h-4 w-4 text-muted-foreground" />
              SIEM Connector Health
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
              {connectors.map((conn) => {
                const healthColor =
                  conn.health_status === "healthy"
                    ? "bg-green-500"
                    : conn.health_status === "degraded"
                    ? "bg-yellow-500"
                    : "bg-red-500";
                return (
                  <div
                    key={conn.id}
                    className="rounded-lg border border-border p-3 hover:bg-muted/30 cursor-pointer transition-colors"
                    onClick={() => navigate("/siem")}
                  >
                    <div className="flex items-center justify-between">
                      <p className="text-sm font-medium truncate">{conn.name}</p>
                      <span className={`h-2.5 w-2.5 rounded-full ${healthColor}`} />
                    </div>
                    <p className="text-xs text-muted-foreground mt-1">
                      {conn.connector_type} &middot; {conn.enabled ? conn.health_status : "disabled"}
                    </p>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
