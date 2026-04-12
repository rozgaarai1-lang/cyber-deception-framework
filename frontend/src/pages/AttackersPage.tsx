import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { PageHeader } from "@/components/shared/PageHeader";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface Attacker {
  id: string;
  ip_address: string;
  threat_score: number;
  total_events: number;
  geo_country: string | null;
  first_seen: string;
  last_seen: string;
  is_known_malicious: boolean;
}

function ThreatScoreText({ score }: { score: number }) {
  const color =
    score > 0.6
      ? "text-red-400"
      : score > 0.3
        ? "text-yellow-400"
        : "text-green-400";
  return <span className={`font-mono font-semibold ${color}`}>{score.toFixed(2)}</span>;
}

export function AttackersPage() {
  const navigate = useNavigate();

  const { data: attackers, isLoading } = useQuery<Attacker[]>({
    queryKey: ["attackers"],
    queryFn: async () => {
      const res = await api.get("/attackers?sort_by=threat_score");
      return res.data;
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader title="Attackers" />

      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">IP Address</th>
              <th className="px-4 py-3 text-left font-medium">Threat Score</th>
              <th className="px-4 py-3 text-left font-medium">Events</th>
              <th className="px-4 py-3 text-left font-medium">Country</th>
              <th className="px-4 py-3 text-left font-medium">First Seen</th>
              <th className="px-4 py-3 text-left font-medium">Last Seen</th>
              <th className="px-4 py-3 text-left font-medium">Malicious</th>
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 5 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-28" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-12" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-10" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-12" /></td>
                </tr>
              ))}
            {!isLoading && attackers?.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-muted-foreground">
                  No attackers found
                </td>
              </tr>
            )}
            {!isLoading &&
              attackers?.map((attacker) => (
                <tr
                  key={attacker.id}
                  onClick={() => navigate(`/attackers/${attacker.id}`)}
                  className="hover:bg-muted/30 cursor-pointer transition-colors border-b border-border"
                >
                  <td className="px-4 py-3 font-mono">{attacker.ip_address}</td>
                  <td className="px-4 py-3"><ThreatScoreText score={attacker.threat_score} /></td>
                  <td className="px-4 py-3">{attacker.total_events}</td>
                  <td className="px-4 py-3">{attacker.geo_country ?? "—"}</td>
                  <td className="px-4 py-3 text-muted-foreground">
                    <TimeAgo date={attacker.first_seen} />
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    <TimeAgo date={attacker.last_seen} />
                  </td>
                  <td className="px-4 py-3">
                    {attacker.is_known_malicious && (
                      <Badge className="bg-red-600 text-white border-transparent">malicious</Badge>
                    )}
                  </td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
