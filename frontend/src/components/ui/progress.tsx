import { cn } from "@/lib/utils";
import { forwardRef } from "react";

interface ProgressProps extends React.HTMLAttributes<HTMLDivElement> {
  value?: number;
  max?: number;
  variant?: "default" | "risk";
}

const Progress = forwardRef<HTMLDivElement, ProgressProps>(
  ({ className, value = 0, max = 100, variant = "default", ...props }, ref) => {
    const percentage = Math.min((value / max) * 100, 100);

    const getColor = () => {
      if (variant !== "risk") return "bg-primary";
      if (percentage >= 80) return "bg-threat-critical";
      if (percentage >= 50) return "bg-threat-high";
      if (percentage >= 25) return "bg-threat-medium";
      if (percentage >= 10) return "bg-threat-low";
      return "bg-threat-safe";
    };

    return (
      <div
        ref={ref}
        className={cn(
          "relative h-2 w-full overflow-hidden rounded-full bg-secondary",
          className,
        )}
        {...props}
      >
        <div
          className={cn(
            "h-full w-full flex-1 transition-all duration-500 ease-out",
            getColor(),
          )}
          style={{ transform: `translateX(-${100 - percentage}%)` }}
        />
      </div>
    );
  },
);
Progress.displayName = "Progress";

export { Progress };
