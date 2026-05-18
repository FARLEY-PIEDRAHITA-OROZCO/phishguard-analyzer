"use client";

import { HelpHub } from "@/components/dashboard";
import { cn } from "@/lib/utils";
import {
  AlertTriangle,
  BarChart3,
  FileSearch,
  Globe,
  Home,
  ScrollText,
  Settings,
  Shield,
  Upload,
  UserCheck,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

const navItems = [
  { icon: Home, label: "Dashboard", href: "/dashboard" },
  { icon: Upload, label: "Upload Email", href: "/analysis/upload" },
  { icon: FileSearch, label: "Analyze Headers", href: "/analysis/headers" },
  { icon: Globe, label: "URL Analysis", href: "/analysis/urls" },
  { icon: Shield, label: "DNS Validator", href: "/analysis/dns" },
  { icon: Shield, label: "Recent Analyses", href: "/dashboard?tab=history" },
  { icon: BarChart3, label: "Statistics", href: "/dashboard?tab=stats" },
  { icon: ScrollText, label: "Reports", href: "/dashboard?tab=reports" },
  { icon: UserCheck, label: "Sender Management", href: "/senders" },
  { icon: Settings, label: "Settings", href: "/senders" },
];

export function Sidebar() {
  const pathname = usePathname();
  const [collapsed, setCollapsed] = useState(false);

  return (
    <aside
      className={cn(
        "fixed left-0 top-0 z-40 flex h-screen flex-col border-r border-border/50 bg-sidebar transition-all duration-300",
        collapsed ? "w-16" : "w-60",
      )}
    >
      <div className="flex h-14 items-center gap-2 border-b border-border/50 px-4">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary">
          <Shield className="h-4 w-4 text-primary-foreground" />
        </div>
        {!collapsed && (
          <span className="text-sm font-semibold text-sidebar-foreground">
            PhishGuard
          </span>
        )}
      </div>

      <nav className="flex-1 space-y-1 p-2">
        {navItems.map((item) => {
          const isActive = pathname === item.href;
          return (
            <Link
              key={item.href}
              href={item.href}
              className={cn(
                "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-all duration-200",
                isActive
                  ? "bg-sidebar-primary/10 text-sidebar-primary"
                  : "text-sidebar-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
              )}
            >
              <item.icon className="h-4 w-4 shrink-0" />
              {!collapsed && <span>{item.label}</span>}
            </Link>
          );
        })}
      </nav>

      <div className="border-t border-border/50 p-2 space-y-1">
        <div className="flex items-center gap-1">
          <HelpHub />
          {!collapsed && (
            <span className="text-xs text-muted-foreground">
              Help & Glossary
            </span>
          )}
        </div>
        <div
          className={cn(
            "flex items-center gap-2 rounded-lg px-3 py-2 text-xs text-muted-foreground",
          )}
        >
          <AlertTriangle className="h-3 w-3" />
          {!collapsed && <span>v1.0.0 · All systems nominal</span>}
        </div>
      </div>
    </aside>
  );
}
