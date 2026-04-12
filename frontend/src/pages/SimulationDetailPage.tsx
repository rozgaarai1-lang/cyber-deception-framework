import { useState } from "react";
import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { PageHeader } from "@/components/shared/PageHeader";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface SimulationRun {
  id: string;
  name: string;
  mode: string;
  status: string;
  total_events: number;
  summary?: Record<string, number>;
}

interface SimulationResult {
  id: string;
  result_type: string;
  data: unknown;
}

const TABS = ["enrichment", "alerts", "incidents", "actions"] as const;
type Tab = (typeof TABS)[number];

const SUMMARY_KEYS = [
  "actions",
  "alerts",
  "incidents",
  "enrichments",
  "actions_requiring_approval",
] as const;

export function SimulationDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [activeTab, setActiveTab] = useState<Tab>("enrichment");

  const { data: run, isLoading: runLoading } = useQuery<SimulationRun>({
    queryKey: ["simulations", id],
    queryFn: async () => {
      const res = await api.get(`/simulations/${id}`);
      return res.data;
    },
    enabled: !!id,
  });

  const { data: results, isLoading: resultsLoading } = useQuery<SimulationResult[]>({
    queryKey: ["simulations", id, "results", activeTab],
    queryFn: async () => {
      const res = await api.get(`/simulations/${id}/results?result_type=${activeTab}`);
      return res.data;
    },
    enabled: !!id,
  });

  return (
    <div className="space-y-6">
      <PageHeader title={run?.name ?? "Simulation Detail"} />

      {runLoading ? (
        <Skeleton className="h-24 w-full" />
      ) : run ? (
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-6 text-sm">
              <div>
                <span className="text-muted-foreground">Name:</span>{" "}
                <span className="font-medium">{run.name}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Mode:</span>{" "}
                <Badge variant={run.mode === "single_event" ? "default" : "secondary"}>
                  {run.mode}
                </Badge>
              </div>
              <div>
                <span className="text-muted-foreground">Status:</span>{" "}
                <StatusBadge status={run.status} />
              </div>
              <div>
                <span className="text-muted-foreground">Events:</span>{" "}
                <span className="font-medium">{run.total_events}</span>
              </div>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {run?.summary && (
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 md:grid-cols-5">
          {SUMMARY_KEYS.map((key) => {
            const value = run.summary?.[key];
            if (value === undefined) return null;
            return (
              <Card key={key}>
                <CardHeader className="pb-2">
                  <CardTitle className="text-3xl font-bold">{value}</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-xs text-muted-foreground capitalize">
                    {key.replace(/_/g, " ")}
                  </p>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      <div className="flex items-center gap-2">
        {TABS.map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`rounded-md px-3 py-2 text-sm font-medium transition-colors ${
              activeTab === tab
                ? "bg-primary text-primary-foreground"
                : "bg-muted text-muted-foreground hover:bg-muted/80"
            }`}
          >
            {tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </div>

      <div className="space-y-4">
        {resultsLoading &&
          Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-32 w-full" />
          ))}
        {!resultsLoading && results?.length === 0 && (
          <p className="py-8 text-center text-sm text-muted-foreground">
            No {activeTab} results
          </p>
        )}
        {!resultsLoading &&
          results?.map((result) => (
            <Card key={result.id}>
              <CardContent className="pt-4">
                <pre className="overflow-auto text-xs font-mono whitespace-pre-wrap">
                  {JSON.stringify(result.data, null, 2)}
                </pre>
              </CardContent>
            </Card>
          ))}
      </div>
    </div>
  );
}
