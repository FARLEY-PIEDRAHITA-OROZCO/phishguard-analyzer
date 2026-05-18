"use client";

import { cn } from "@/lib/utils";
import {
  AlertTriangle,
  BarChart3,
  FileSearch,
  Globe,
  Home,
  Menu,
  ScrollText,
  Settings,
  Shield,
  Upload,
  UserCheck,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

const mobileNavItems = [
  { icon: Home, label: "Dashboard", href: "/dashboard" },
  { icon: Upload, label: "Upload Email", href: "/analysis/upload" },
  { icon: FileSearch, label: "Analyze Headers", href: "/analysis/headers" },
  { icon: Globe, label: "URL Analysis", href: "/analysis/urls" },
  { icon: Shield, label: "Recent Analyses", href: "/dashboard?tab=history" },
  { icon: BarChart3, label: "Statistics", href: "/dashboard?tab=stats" },
  { icon: ScrollText, label: "Reports", href: "/dashboard?tab=reports" },
  { icon: UserCheck, label: "Sender Management", href: "/senders" },
  { icon: Settings, label: "Settings", href: "/senders" },
];

export function Header() {
  const pathname = usePathname();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <>
      <header className="sticky top-0 z-30 flex h-14 items-center gap-4 border-b border-border/50 bg-background/80 backdrop-blur-xl px-4 lg:px-6">
        <button
          className="lg:hidden"
          onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
        >
          <Menu className="h-5 w-5" />
        </button>

        <div className="flex items-center gap-2 lg:hidden">
          <Shield className="h-5 w-5 text-primary" />
          <span className="text-sm font-semibold">PhishGuard</span>
        </div>

        <div className="flex-1" />

        <div className="flex items-center gap-2">
          <div className="flex h-8 w-8 items-center justify-center rounded-full bg-primary/10 text-xs font-medium text-primary">
            PG
          </div>
        </div>
      </header>

      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/50 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <aside
        className={cn(
          "fixed left-0 top-0 z-50 flex h-full w-64 flex-col border-r border-border/50 bg-sidebar transition-transform duration-300 lg:hidden",
          mobileMenuOpen ? "translate-x-0" : "-translate-x-full",
        )}
      >
        <div className="flex h-14 items-center justify-between border-b border-border/50 px-4">
          <div className="flex items-center gap-2">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary">
              <Shield className="h-4 w-4 text-primary-foreground" />
            </div>
            <span className="text-sm font-semibold text-sidebar-foreground">
              PhishGuard
            </span>
          </div>
          <button onClick={() => setMobileMenuOpen(false)}>
            <X className="h-5 w-5 text-sidebar-foreground" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-2 overflow-y-auto">
          {mobileNavItems.map((item) => {
            const isActive = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileMenuOpen(false)}
                className={cn(
                  "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-all duration-200",
                  isActive
                    ? "bg-sidebar-primary/10 text-sidebar-primary"
                    : "text-sidebar-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
                )}
              >
                <item.icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-border/50 p-3">
          <div className="flex items-center gap-2 rounded-lg px-3 py-2 text-xs text-muted-foreground">
            <AlertTriangle className="h-3 w-3" />
            <span>v1.0.0 · All systems nominal</span>
          </div>
        </div>
      </aside>
    </>
  );
}
