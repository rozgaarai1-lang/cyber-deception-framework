import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const colorMap: Record<string, string> = {
  open: "bg-blue-600 text-white",
  acknowledged: "bg-purple-600 text-white",
  investigating: "bg-yellow-600 text-white",
  resolved: "bg-green-600 text-white",
  false_positive: "bg-gray-600 text-white",
};

interface StatusBadgeProps {
  status: string;
  className?: string;
}

export function StatusBadge({ status, className }: StatusBadgeProps) {
  const colors = colorMap[status] ?? colorMap.open;
  return (
    <Badge className={cn(colors, "border-transparent", className)}>
      {status.replace("_", " ")}
    </Badge>
  );
}
