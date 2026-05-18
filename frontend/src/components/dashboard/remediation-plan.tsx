"use client";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { Finding } from "@/types";
import { CheckCircle2, Circle, ListChecks } from "lucide-react";
import { useCallback, useState } from "react";

interface RemediationPlanProps {
  findings: Finding[];
}

const severityOrder = ["critical", "high", "medium"] as const;
const severityLabel: Record<string, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
};

export function RemediationPlan({ findings }: RemediationPlanProps) {
  const actionable = findings.filter(
    (f) =>
      (f.severity === "critical" ||
        f.severity === "high" ||
        f.severity === "medium") &&
      f.recommendation,
  );

  const [checked, setChecked] = useState<Set<string>>(new Set());

  const toggle = useCallback((id: string) => {
    setChecked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const total = actionable.length;
  const done = checked.size;

  if (total === 0) return null;

  const grouped = severityOrder
    .map((sev) => ({
      severity: sev,
      items: actionable.filter((f) => f.severity === sev),
    }))
    .filter((g) => g.items.length > 0);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ListChecks className="h-4 w-4" />
            <span>Remediation Plan</span>
          </div>
          <Badge variant="secondary" className="text-xs">
            {done} of {total} done
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {grouped.map((group) => (
          <div key={group.severity}>
            <h4 className="mb-2 text-sm font-semibold capitalize">
              {severityLabel[group.severity] ?? group.severity}
              <span className="ml-1.5 text-muted-foreground font-normal">
                ({group.items.length})
              </span>
            </h4>
            <div className="space-y-1.5">
              {group.items.map((item) => {
                const isChecked = checked.has(item.id);
                return (
                  <button
                    key={item.id}
                    onClick={() => toggle(item.id)}
                    className={`flex w-full items-start gap-3 rounded-lg border p-3 text-left transition-all ${
                      isChecked
                        ? "border-green-500/30 bg-green-500/5"
                        : "border-border/50 hover:border-border"
                    }`}
                  >
                    <div className="mt-0.5 shrink-0">
                      {isChecked ? (
                        <CheckCircle2 className="h-4 w-4 text-green-500" />
                      ) : (
                        <Circle className="h-4 w-4 text-muted-foreground" />
                      )}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`text-sm font-medium ${
                            isChecked
                              ? "line-through text-muted-foreground"
                              : ""
                          }`}
                        >
                          {item.title}
                        </span>
                        <Badge
                          variant={item.severity as never}
                          className="text-[10px]"
                        >
                          {item.severity}
                        </Badge>
                      </div>
                      {item.recommendation && (
                        <p
                          className={`mt-0.5 text-xs ${
                            isChecked
                              ? "text-muted-foreground/60"
                              : "text-muted-foreground"
                          }`}
                        >
                          {item.recommendation}
                        </p>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
