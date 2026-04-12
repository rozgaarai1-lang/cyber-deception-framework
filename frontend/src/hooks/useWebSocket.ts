import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { WSClient } from "@/lib/websocket";

const DEFAULT_CHANNELS = ["alerts", "incidents", "attackers"];

export function useWebSocket(): { connected: boolean } {
  const { accessToken, isAuthenticated } = useAuth();
  const queryClient = useQueryClient();
  const [connected, setConnected] = useState(false);
  const clientRef = useRef<WSClient | null>(null);

  useEffect(() => {
    if (!isAuthenticated || !accessToken) {
      setConnected(false);
      return;
    }

    const client = new WSClient(
      `/ws?token=${accessToken}`,
      (data) => {
        const channel = data.channel as string | undefined;
        if (channel) {
          queryClient.invalidateQueries({ queryKey: [channel] });
          const prefix = channel.split(":")[0];
          if (prefix !== channel) {
            queryClient.invalidateQueries({ queryKey: [prefix] });
          }
        }
      },
      (status) => {
        setConnected(status === "connected");
      },
    );

    client.connect();
    clientRef.current = client;

    // Subscribe after a short delay to allow connection to establish
    const subTimer = setTimeout(() => {
      client.subscribe(DEFAULT_CHANNELS);
    }, 500);

    return () => {
      clearTimeout(subTimer);
      client.disconnect();
      clientRef.current = null;
    };
  }, [isAuthenticated, accessToken, queryClient]);

  return { connected };
}
