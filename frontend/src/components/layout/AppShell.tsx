import { Outlet } from "react-router-dom";
import { Sidebar } from "@/components/layout/Sidebar";
import { useWebSocket } from "@/hooks/useWebSocket";

export function AppShell() {
  const { connected } = useWebSocket();

  return (
    <div className="flex h-screen bg-background">
      <Sidebar connected={connected} />
      <main className="flex-1 overflow-auto p-6">
        <Outlet />
      </main>
    </div>
  );
}
