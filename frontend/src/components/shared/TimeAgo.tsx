import { formatDistanceToNow } from "date-fns";

interface TimeAgoProps {
  date: string | Date;
  className?: string;
}

export function TimeAgo({ date, className }: TimeAgoProps) {
  const d = typeof date === "string" ? new Date(date) : date;
  const relative = formatDistanceToNow(d, { addSuffix: true });

  return (
    <time dateTime={d.toISOString()} title={d.toISOString()} className={className}>
      {relative}
    </time>
  );
}
