import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface SIEMConnector {
  id: string;
  name: string;
  connector_type: string;
  enabled: boolean;
  health_status: string;
  error_count: number;
  last_dispatch_at: string | null;
  config: Record<string, unknown>;
}

const TYPE_COLORS: Record<string, string> = {
  splunk_hec: "bg-orange-600 text-white",
  elastic: "bg-blue-600 text-white",
  syslog: "bg-gray-600 text-white",
  webhook: "bg-green-600 text-white",
};

const HEALTH_COLORS: Record<string, string> = {
  green: "bg-green-500",
  yellow: "bg-yellow-500",
  red: "bg-red-500",
};

const CONNECTOR_TYPES = ["splunk_hec", "elastic", "syslog", "webhook"] as const;

export function SIEMPage() {
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const isCommander = user?.role === "commander";

  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [formName, setFormName] = useState("");
  const [formType, setFormType] = useState<string>("splunk_hec");
  const [formConfig, setFormConfig] = useState("{}");
  const [formEnabled, setFormEnabled] = useState(true);

  const { data: connectors, isLoading } = useQuery<SIEMConnector[]>({
    queryKey: ["siem"],
    queryFn: async () => {
      const res = await api.get("/siem/connectors");
      return res.data;
    },
  });

  const createMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post("/siem/connectors", body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["siem"] });
      resetForm();
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) =>
      api.put(`/siem/connectors/${id}`, body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["siem"] });
      resetForm();
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/siem/connectors/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["siem"] });
    },
  });

  const testMutation = useMutation({
    mutationFn: (id: string) => api.post(`/siem/connectors/${id}/test`),
    onSuccess: (_data, _id) => {
      alert("Test succeeded");
    },
    onError: () => {
      alert("Test failed");
    },
  });

  const healthMutation = useMutation({
    mutationFn: (id: string) => api.get(`/siem/connectors/${id}/health`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["siem"] });
    },
  });

  const resetForm = () => {
    setShowForm(false);
    setEditingId(null);
    setFormName("");
    setFormType("splunk_hec");
    setFormConfig("{}");
    setFormEnabled(true);
  };

  const startEdit = (c: SIEMConnector) => {
    setEditingId(c.id);
    setFormName(c.name);
    setFormType(c.connector_type);
    setFormConfig(JSON.stringify(c.config, null, 2));
    setFormEnabled(c.enabled);
    setShowForm(true);
  };

  const handleSubmit = () => {
    if (!formName.trim()) return;
    let config: unknown;
    try {
      config = JSON.parse(formConfig);
    } catch {
      alert("Invalid JSON in config field");
      return;
    }
    const body = { name: formName, connector_type: formType, config, enabled: formEnabled };
    if (editingId) {
      updateMutation.mutate({ id: editingId, body });
    } else {
      createMutation.mutate(body);
    }
  };

  const handleDelete = (id: string) => {
    if (window.confirm("Delete this connector?")) {
      deleteMutation.mutate(id);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader title="SIEM Connectors">
        {isCommander && !showForm && (
          <Button size="sm" onClick={() => setShowForm(true)}>
            Add Connector
          </Button>
        )}
      </PageHeader>

      {isCommander && showForm && (
        <div className="rounded-md border border-border p-4 space-y-4">
          <h3 className="text-sm font-medium">
            {editingId ? "Edit Connector" : "New Connector"}
          </h3>
          <input
            value={formName}
            onChange={(e) => setFormName(e.target.value)}
            placeholder="Connector name"
            className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
          />
          <select
            value={formType}
            onChange={(e) => setFormType(e.target.value)}
            className="rounded-md border border-border bg-background px-3 py-2 text-sm"
          >
            {CONNECTOR_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <textarea
            value={formConfig}
            onChange={(e) => setFormConfig(e.target.value)}
            rows={5}
            placeholder="Config JSON"
            className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm font-mono"
          />
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={formEnabled}
              onChange={(e) => setFormEnabled(e.target.checked)}
            />
            Enabled
          </label>
          <div className="flex items-center gap-2">
            <Button
              onClick={handleSubmit}
              disabled={createMutation.isPending || updateMutation.isPending || !formName.trim()}
            >
              {editingId
                ? updateMutation.isPending
                  ? "Saving..."
                  : "Save"
                : createMutation.isPending
                  ? "Creating..."
                  : "Create"}
            </Button>
            <Button variant="outline" onClick={resetForm}>
              Cancel
            </Button>
          </div>
        </div>
      )}

      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">Name</th>
              <th className="px-4 py-3 text-left font-medium">Type</th>
              <th className="px-4 py-3 text-left font-medium">Enabled</th>
              <th className="px-4 py-3 text-left font-medium">Health</th>
              <th className="px-4 py-3 text-left font-medium">Errors</th>
              <th className="px-4 py-3 text-left font-medium">Last Dispatch</th>
              {isCommander && <th className="px-4 py-3 text-left font-medium">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 3 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-32" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-8" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-8" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-12" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  {isCommander && <td className="px-4 py-3"><Skeleton className="h-5 w-40" /></td>}
                </tr>
              ))}
            {!isLoading && connectors?.length === 0 && (
              <tr>
                <td colSpan={isCommander ? 7 : 6} className="px-4 py-8 text-center text-muted-foreground">
                  No SIEM connectors configured
                </td>
              </tr>
            )}
            {!isLoading &&
              connectors?.map((c) => (
                <tr key={c.id} className="border-b border-border">
                  <td className="px-4 py-3 font-medium">{c.name}</td>
                  <td className="px-4 py-3">
                    <Badge className={`${TYPE_COLORS[c.connector_type] ?? ""} border-transparent`}>
                      {c.connector_type}
                    </Badge>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-block h-2 w-2 rounded-full ${c.enabled ? "bg-green-500" : "bg-gray-500"}`}
                    />
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-block h-2 w-2 rounded-full ${HEALTH_COLORS[c.health_status] ?? "bg-gray-500"}`}
                    />
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">{c.error_count}</td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {c.last_dispatch_at ? <TimeAgo date={c.last_dispatch_at} /> : "Never"}
                  </td>
                  {isCommander && (
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => testMutation.mutate(c.id)}
                          disabled={testMutation.isPending}
                        >
                          Test
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => healthMutation.mutate(c.id)}
                          disabled={healthMutation.isPending}
                        >
                          Health
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => startEdit(c)}>
                          Edit
                        </Button>
                        <Button
                          size="sm"
                          variant="destructive"
                          onClick={() => handleDelete(c.id)}
                          disabled={deleteMutation.isPending}
                        >
                          Delete
                        </Button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
