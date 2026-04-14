import { NavLink } from "react-router-dom";
import {
  AlertTriangle,
  Shield,
  Users,
  LogOut,
  Server,
  ShieldBan,
  FlaskConical,
  Radio,
  Settings2,
  LayoutDashboard,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { useAuth } from "@/hooks/useAuth";
import { cn } from "@/lib/utils";

const operationsNav = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/alerts", label: "Alerts", icon: AlertTriangle },
  { to: "/incidents", label: "Incidents", icon: Shield },
  { to: "/attackers", label: "Attackers", icon: Users },
  { to: "/honeypots", label: "Honeypots", icon: Server },
  { to: "/containment", label: "Containment", icon: ShieldBan },
];

const configNav = [
  { to: "/simulations", label: "Simulations", icon: FlaskConical },
  { to: "/siem", label: "SIEM", icon: Radio },
  { to: "/settings", label: "Settings", icon: Settings2 },
];

interface SidebarProps {
  connected: boolean;
}

export function Sidebar({ connected }: SidebarProps) {
  const { user, logout } = useAuth();

  return (
    <aside className="flex h-full w-64 flex-col border-r bg-card">
      {/* Header */}
      <div className="px-6 py-5">
        <h2 className="text-xl font-bold tracking-tight">CDF</h2>
        <p className="text-xs text-muted-foreground">
          Cyber Deception Framework
        </p>
      </div>

      <Separator />

      {/* Navigation */}
      <nav className="flex-1 space-y-4 px-3 py-4 overflow-y-auto">
        <div>
          <p className="px-3 mb-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Operations</p>
          <div className="space-y-1">
            {operationsNav.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors",
                    isActive
                      ? "bg-primary text-primary-foreground"
                      : "text-muted-foreground hover:bg-accent hover:text-accent-foreground",
                  )
                }
              >
                <Icon className="h-4 w-4" />
                {label}
              </NavLink>
            ))}
          </div>
        </div>
        <div>
          <p className="px-3 mb-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Config</p>
          <div className="space-y-1">
            {configNav.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors",
                    isActive
                      ? "bg-primary text-primary-foreground"
                      : "text-muted-foreground hover:bg-accent hover:text-accent-foreground",
                  )
                }
              >
                <Icon className="h-4 w-4" />
                {label}
              </NavLink>
            ))}
          </div>
        </div>
      </nav>

      <Separator />

      {/* Footer */}
      <div className="px-4 py-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span
              className={cn(
                "h-2 w-2 rounded-full",
                connected ? "bg-green-500" : "bg-red-500",
              )}
            />
            <span className="text-sm text-muted-foreground">
              {user?.username ?? "—"}
            </span>
          </div>
          <Button variant="ghost" size="icon" onClick={logout} title="Logout">
            <LogOut className="h-4 w-4" />
          </Button>
        </div>
      </div>
    </aside>
  );
}
