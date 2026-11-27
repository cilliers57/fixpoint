"use client";

import * as React from "react";

import { PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ScannerRepoInput, ScannerTool, ScannerToolInfo } from "@/lib/types";

const TIER_LABELS = [
  t("Passive — never touches a live target"),
  t("Live, designed non-mutating"),
  t("Can change target state"),
];

// Select scanners, then fill in only the fields the selection actually
// needs (repo-based tools get a repeatable repo list — this is also where
// "scan multiple repos at once" lives: every selected repo-based tool runs
// against every listed repo), then fire them all via one call to
// POST /api/scanners/run-batch.
export function ScannerWizard({
  tools,
  open,
  onOpenChange,
  onLaunched,
}: {
  tools: ScannerToolInfo[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onLaunched: () => void;
}) {
  const [selected, setSelected] = React.useState<Set<ScannerTool>>(new Set());
  const [repos, setRepos] = React.useState<ScannerRepoInput[]>([{ repo_url: "", branch: "" }]);
  const [targetURL, setTargetURL] = React.useState("");
  const [image, setImage] = React.useState("");
  const [schemaURL, setSchemaURL] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);

  React.useEffect(() => {
    if (!open) {
      setSelected(new Set());
      setRepos([{ repo_url: "", branch: "" }]);
      setTargetURL("");
      setImage("");
      setSchemaURL("");
    }
  }, [open]);

  const byTier: ScannerToolInfo[][] = [[], [], []];
  for (const tool of tools) byTier[tool.intrusiveness]?.push(tool);

  const selectedTools = tools.filter((d) => selected.has(d.tool));
  const needsRepo = selectedTools.some((d) => d.needs_repo);
  const needsTarget = selectedTools.some((d) => d.needs_target);
  const needsImage = selectedTools.some((d) => d.needs_image);
  const needsSchema = selectedTools.some((d) => d.needs_schema);
  const validRepos = repos.filter((r) => r.repo_url.trim() !== "");

  const scanCount = selectedTools.reduce((n, d) => n + (d.needs_repo ? validRepos.length : 1), 0);
  const ready =
    selectedTools.length > 0 &&
    (!needsRepo || validRepos.length > 0) &&
    (!needsTarget || targetURL.trim() !== "") &&
    (!needsImage || image.trim() !== "") &&
    (!needsSchema || schemaURL.trim() !== "");

  function toggle(toolName: ScannerTool) {
    setSelected((cur) => {
      const next = new Set(cur);
      if (next.has(toolName)) next.delete(toolName);
      else next.add(toolName);
      return next;
    });
  }

  async function launch() {
    setSubmitting(true);
    try {
      const result = await api.runScannerBatch({
        tools: Array.from(selected),
        repos: needsRepo
          ? validRepos.map((r) => ({ repo_url: r.repo_url.trim(), branch: r.branch?.trim() || undefined }))
          : undefined,
        target_url: needsTarget ? targetURL.trim() : undefined,
        image: needsImage ? image.trim() : undefined,
        schema_url: needsSchema ? schemaURL.trim() : undefined,
      });
      const created = result.created ?? [];
      const errors = result.errors ?? [];
      if (created.length > 0) {
        toast.success(t("Started {count} scans", { count: created.length }));
      }
      for (const e of errors) {
        toast.error(`${e.tool}: ${e.message}`);
      }
      if (created.length > 0) {
        onLaunched();
        onOpenChange(false);
      }
    } catch (err) {
      toast.error(t("Failed to start scans: {error}", { error: (err as Error).message }));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("Run multiple scanners")}</DialogTitle>
        </DialogHeader>

        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-3">
            {byTier.map(
              (group, tier) =>
                group.length > 0 && (
                  <div key={TIER_LABELS[tier]} className="flex flex-col gap-1.5">
                    <div className="font-medium text-muted-foreground text-xs">{TIER_LABELS[tier]}</div>
                    {group.map((tool) => (
                      <label
                        key={tool.tool}
                        htmlFor={`scanner-tool-${tool.tool}`}
                        className="flex items-center gap-2 text-sm"
                      >
                        <Checkbox
                          id={`scanner-tool-${tool.tool}`}
                          checked={selected.has(tool.tool)}
                          onCheckedChange={() => toggle(tool.tool)}
                        />
                        {tool.label}
                        {!tool.available && (
                          <span className="text-muted-foreground text-xs">({t("Not installed")})</span>
                        )}
                      </label>
                    ))}
                  </div>
                ),
            )}
          </div>

          {selectedTools.length > 0 && (
            <div className="flex flex-col gap-3 border-t pt-3">
              {needsRepo && (
                <div className="flex flex-col gap-2">
                  <Label>{t("Repositories (one scan per tool per repo)")}</Label>
                  {repos.map((repo, i) => (
                    // biome-ignore lint/suspicious/noArrayIndexKey: rows are only ever appended/removed from the end-adjacent position, order is the only identity here
                    <div key={i} className="flex gap-2">
                      <Input
                        value={repo.repo_url}
                        onChange={(e) =>
                          setRepos((cur) => cur.map((r, j) => (j === i ? { ...r, repo_url: e.target.value } : r)))
                        }
                        placeholder={t("github.com/owner/repo")}
                        className="h-8 flex-1"
                      />
                      <Input
                        value={repo.branch}
                        onChange={(e) =>
                          setRepos((cur) => cur.map((r, j) => (j === i ? { ...r, branch: e.target.value } : r)))
                        }
                        placeholder={t("Branch")}
                        className="h-8 w-24"
                      />
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-8 shrink-0"
                        disabled={repos.length === 1}
                        onClick={() => setRepos((cur) => cur.filter((_, j) => j !== i))}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  ))}
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-7 w-fit"
                    onClick={() => setRepos((cur) => [...cur, { repo_url: "", branch: "" }])}
                  >
                    <PlusIcon data-icon="inline-start" className="size-3.5" />
                    {t("Add repo")}
                  </Button>
                </div>
              )}
              {needsTarget && (
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Authorized target URL")}</Label>
                  <Input value={targetURL} onChange={(e) => setTargetURL(e.target.value)} className="h-8" />
                </div>
              )}
              {needsImage && (
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Image, e.g. acme/widget:latest")}</Label>
                  <Input value={image} onChange={(e) => setImage(e.target.value)} className="h-8" />
                </div>
              )}
              {needsSchema && (
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Schema path or URL")}</Label>
                  <Input value={schemaURL} onChange={(e) => setSchemaURL(e.target.value)} className="h-8" />
                </div>
              )}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("Cancel")}
          </Button>
          <Button disabled={!ready || submitting} onClick={launch}>
            {submitting ? t("Starting…") : t("Launch {count} scans", { count: scanCount })}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
