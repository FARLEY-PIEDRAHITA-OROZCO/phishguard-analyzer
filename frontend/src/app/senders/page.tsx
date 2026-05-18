"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import type {
  BlockedSender,
  BlockedSenderCreate,
  KnownSender,
  KnownSenderCreate,
} from "@/types";
import {
  Ban,
  CheckCircle2,
  CircleX,
  Plus,
  Shield,
  UserCheck,
  UserX,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

type Tab = "known" | "blocked";

export default function SendersPage() {
  const [tab, setTab] = useState<Tab>("known");
  const [knownSenders, setKnownSenders] = useState<KnownSender[]>([]);
  const [blockedSenders, setBlockedSenders] = useState<BlockedSender[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAddKnown, setShowAddKnown] = useState(false);
  const [showAddBlocked, setShowAddBlocked] = useState(false);

  const [knownForm, setKnownForm] = useState<KnownSenderCreate>({
    email: "",
    display_name: "",
    notes: "",
  });
  const [blockedForm, setBlockedForm] = useState<BlockedSenderCreate>({
    email: "",
    domain: "",
    reason: "",
    pattern_type: "exact",
  });

  const fetchData = useCallback(async () => {
    setLoading(true);
    try {
      const [knownRes, blockedRes] = await Promise.all([
        api.listKnownSenders(),
        api.listBlockedSenders(),
      ]);
      if (knownRes.success && knownRes.data) setKnownSenders(knownRes.data);
      if (blockedRes.success && blockedRes.data)
        setBlockedSenders(blockedRes.data);
    } catch {
      toast.error("Failed to load sender data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  const addKnown = async () => {
    if (!knownForm.email) {
      toast.error("Email is required");
      return;
    }
    try {
      const res = await api.addKnownSender(knownForm);
      if (res.success) {
        toast.success("Known sender added");
        setShowAddKnown(false);
        setKnownForm({ email: "", display_name: "", notes: "" });
        fetchData();
      } else {
        toast.error(res.error ?? "Failed to add");
      }
    } catch {
      toast.error("Failed to add known sender");
    }
  };

  const confirmKnown = async (id: string) => {
    try {
      const res = await api.confirmKnownSender(id);
      if (res.success) {
        toast.success("Sender confirmed");
        fetchData();
      }
    } catch {
      toast.error("Failed to confirm");
    }
  };

  const deleteKnown = async (id: string) => {
    try {
      const res = await api.deleteKnownSender(id);
      if (res.success) {
        toast.success("Sender removed");
        fetchData();
      }
    } catch {
      toast.error("Failed to remove");
    }
  };

  const addBlocked = async () => {
    if (!blockedForm.email && !blockedForm.domain) {
      toast.error("Email or domain is required");
      return;
    }
    try {
      const res = await api.addBlockedSender(blockedForm);
      if (res.success) {
        toast.success("Blocked sender added");
        setShowAddBlocked(false);
        setBlockedForm({
          email: "",
          domain: "",
          reason: "",
          pattern_type: "exact",
        });
        fetchData();
      } else {
        toast.error(res.error ?? "Failed to add");
      }
    } catch {
      toast.error("Failed to add blocked sender");
    }
  };

  const deactivateBlocked = async (id: string) => {
    try {
      const res = await api.deactivateBlockedSender(id);
      if (res.success) {
        toast.success("Block deactivated");
        fetchData();
      }
    } catch {
      toast.error("Failed to deactivate");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            Sender Management
          </h1>
          <p className="text-sm text-muted-foreground">
            Manage known contacts and blocked senders for sender reputation
            analysis
          </p>
        </div>
      </div>

      <div className="flex items-center gap-1 rounded-lg bg-secondary p-1 w-fit">
        <button
          onClick={() => setTab("known")}
          className={`flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition-all ${
            tab === "known"
              ? "bg-background text-foreground shadow-sm"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          <UserCheck className="h-4 w-4" />
          Known Senders
        </button>
        <button
          onClick={() => setTab("blocked")}
          className={`flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition-all ${
            tab === "blocked"
              ? "bg-background text-foreground shadow-sm"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          <Ban className="h-4 w-4" />
          Blocked Senders
        </button>
      </div>

      {tab === "known" && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Known Senders</CardTitle>
              <CardDescription>
                Senders automatically recognized as safe contacts
              </CardDescription>
            </div>
            <Button size="sm" onClick={() => setShowAddKnown(!showAddKnown)}>
              <Plus className="mr-2 h-4 w-4" />
              {showAddKnown ? "Cancel" : "Add Known Sender"}
            </Button>
          </CardHeader>
          <CardContent>
            {showAddKnown && (
              <div className="mb-6 rounded-lg border border-border/50 p-4 space-y-3">
                <h4 className="text-sm font-medium">Add Known Sender</h4>
                <div className="grid gap-3 md:grid-cols-3">
                  <input
                    placeholder="Email *"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
                    value={knownForm.email}
                    onChange={(e) =>
                      setKnownForm({ ...knownForm, email: e.target.value })
                    }
                  />
                  <input
                    placeholder="Display Name"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
                    value={knownForm.display_name ?? ""}
                    onChange={(e) =>
                      setKnownForm({
                        ...knownForm,
                        display_name: e.target.value,
                      })
                    }
                  />
                  <input
                    placeholder="Notes"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
                    value={knownForm.notes ?? ""}
                    onChange={(e) =>
                      setKnownForm({ ...knownForm, notes: e.target.value })
                    }
                  />
                </div>
                <Button size="sm" onClick={addKnown}>
                  Add Sender
                </Button>
              </div>
            )}

            {loading ? (
              <div className="space-y-3">
                {[...Array(3)].map((_, i) => (
                  <Skeleton key={i} className="h-12 w-full" />
                ))}
              </div>
            ) : knownSenders.length === 0 ? (
              <div className="flex flex-col items-center py-12 text-muted-foreground">
                <UserCheck className="mb-2 h-8 w-8" />
                <p className="text-sm">No known senders yet</p>
                <p className="text-xs">
                  Add known senders or they will be auto-learned from safe
                  analyses
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                {knownSenders.map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between rounded-lg border border-border/50 p-3"
                  >
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm">{s.email}</span>
                        <Badge variant="outline" className="text-[10px]">
                          {s.source}
                        </Badge>
                        {s.is_verified ? (
                          <Badge variant="safe" className="text-[10px]">
                            <CheckCircle2 className="mr-1 h-3 w-3" />
                            Verified
                          </Badge>
                        ) : (
                          <Badge variant="low" className="text-[10px]">
                            Pending
                          </Badge>
                        )}
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">
                        Domain: {s.domain}
                        {s.display_name ? ` · Name: ${s.display_name}` : ""} ·
                        Added: {formatDate(s.created_at)}
                      </p>
                    </div>
                    <div className="flex items-center gap-1 shrink-0 ml-4">
                      {!s.is_verified && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-8"
                          onClick={() => confirmKnown(s.id)}
                        >
                          <CheckCircle2 className="h-4 w-4 text-green-500 mr-1" />
                          Confirm
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-8"
                        onClick={() => deleteKnown(s.id)}
                      >
                        <CircleX className="h-4 w-4 text-destructive mr-1" />
                        Remove
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {tab === "blocked" && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Blocked Senders</CardTitle>
              <CardDescription>
                Email addresses and domains blocked from analysis
              </CardDescription>
            </div>
            <Button
              size="sm"
              variant="destructive"
              onClick={() => setShowAddBlocked(!showAddBlocked)}
            >
              <Plus className="mr-2 h-4 w-4" />
              {showAddBlocked ? "Cancel" : "Block Sender"}
            </Button>
          </CardHeader>
          <CardContent>
            {showAddBlocked && (
              <div className="mb-6 rounded-lg border border-border/50 p-4 space-y-3">
                <h4 className="text-sm font-medium">Block Sender</h4>
                <div className="grid gap-3 md:grid-cols-2">
                  <input
                    placeholder="Email"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
                    value={blockedForm.email ?? ""}
                    onChange={(e) =>
                      setBlockedForm({
                        ...blockedForm,
                        email: e.target.value || undefined,
                      })
                    }
                  />
                  <input
                    placeholder="Domain"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
                    value={blockedForm.domain ?? ""}
                    onChange={(e) =>
                      setBlockedForm({
                        ...blockedForm,
                        domain: e.target.value || undefined,
                      })
                    }
                  />
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <select
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
                    value={blockedForm.pattern_type}
                    onChange={(e) =>
                      setBlockedForm({
                        ...blockedForm,
                        pattern_type: e.target.value as
                          | "exact"
                          | "domain"
                          | "wildcard",
                      })
                    }
                  >
                    <option value="exact">Exact match</option>
                    <option value="domain">Domain match</option>
                    <option value="wildcard">Wildcard (*@domain)</option>
                  </select>
                  <input
                    placeholder="Reason"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
                    value={blockedForm.reason ?? ""}
                    onChange={(e) =>
                      setBlockedForm({ ...blockedForm, reason: e.target.value })
                    }
                  />
                </div>
                <Button size="sm" variant="destructive" onClick={addBlocked}>
                  Block Sender
                </Button>
              </div>
            )}

            {loading ? (
              <div className="space-y-3">
                {[...Array(3)].map((_, i) => (
                  <Skeleton key={i} className="h-12 w-full" />
                ))}
              </div>
            ) : blockedSenders.length === 0 ? (
              <div className="flex flex-col items-center py-12 text-muted-foreground">
                <Shield className="mb-2 h-8 w-8" />
                <p className="text-sm">No blocked senders</p>
                <p className="text-xs">
                  Blocked senders help detect threats during analysis
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                {blockedSenders.map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between rounded-lg border border-border/50 p-3"
                  >
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm">
                          {s.email ?? s.domain}
                        </span>
                        <Badge variant="outline" className="text-[10px]">
                          {s.pattern_type}
                        </Badge>
                        {s.is_active ? (
                          <Badge variant="destructive" className="text-[10px]">
                            Active
                          </Badge>
                        ) : (
                          <Badge variant="secondary" className="text-[10px]">
                            Inactive
                          </Badge>
                        )}
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">
                        Source: {s.source}
                        {s.reason ? ` · Reason: ${s.reason}` : ""} · Created:{" "}
                        {formatDate(s.created_at)}
                      </p>
                    </div>
                    <div className="flex items-center gap-1 shrink-0 ml-4">
                      {s.is_active && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-8"
                          onClick={() => deactivateBlocked(s.id)}
                        >
                          <UserX className="h-4 w-4 text-destructive mr-1" />
                          Deactivate
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
