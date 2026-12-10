// test-derivation.ts
import { readFileSync } from "node:fs";

// src/ExposureChains.tsx
import { useCallback, useEffect as useEffect2, useMemo as useMemo2, useRef as useRef2, useState as useState2 } from "react";
import { AlertTriangle as AlertTriangle2, RefreshCw, ShieldAlert } from "lucide-react";

// src/components.tsx
import { AlertCircle, ArrowRight, Check, ChevronDown as ChevronDown2, Database, LoaderCircle, X as X2 } from "lucide-react";

// ../../p7-exposure-page/mac-current-frontend/design-system/components.tsx
import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, ChevronDown, Search, X, ZoomIn, ZoomOut } from "lucide-react";

// src/components.tsx
import { jsx, jsxs } from "react/jsx-runtime";
function label(value) {
  return value.replace(/[_.-]/g, " ").replace(/\b\w/g, (x) => x.toUpperCase());
}

// src/ExposureChains.tsx
import { Fragment, jsx as jsx2, jsxs as jsxs2 } from "react/jsx-runtime";
function safeText(value, fallback = "\u2014") {
  return typeof value === "string" && value ? value : fallback;
}
function safeLabel(value) {
  return typeof value === "string" && value ? label(value) : "Unknown";
}
function asArray(value) {
  return Array.isArray(value) ? value : [];
}
function asRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
}
function nodeAttr(node, key) {
  return node ? asRecord(node.attributes)[key] : void 0;
}
function attrTextOrNull(node, key) {
  const raw = nodeAttr(node, key);
  return typeof raw === "string" && raw ? raw : null;
}
function severityOf(node) {
  const raw = nodeAttr(node, "severity");
  return typeof raw === "string" && raw ? raw.toLowerCase() : "unknown";
}
var SUPPORTED_SCHEMA_VERSION = 7;
var SUPPORTED_SCOPE = "saved_inventory_evidence";
var MAX_FINDINGS = 500;
var MAX_ALTERNATE_PATHS = 10;
var RELEASE_KIND = "release_artifact";
var PROVENANCE_CLASSES = /* @__PURE__ */ new Set(["observed", "imported_declaration", "derived_fact", "assumption", "unknown"]);
function nodeKey(type, id) {
  return `${type}|${id}`;
}
function edgeSortKey(edge) {
  return typeof edge.id === "string" ? edge.id : "";
}
function provenanceClassification(edge) {
  const c = edge.provenance && typeof edge.provenance.classification === "string" ? edge.provenance.classification : "unknown";
  return PROVENANCE_CLASSES.has(c) ? c : "unknown";
}
function modeledStatement(level) {
  const subject = level === "release" ? "the scanned release artifact" : "the scanned resource";
  return `Detected exposure over stored evidence \u2014 not an observed compromise and not a verified modeled attack path. The vulnerable component version is present in ${subject}; this finding does not state that the vulnerability was reached, exploited, or that any workload is compromised.`;
}
function assumptionsFor(level, followedHop, affectedId) {
  const subject = level === "release" ? "the scanned release artifact" : "the scanned resource";
  const list = [
    `The component version recorded in the scan is the version present in ${subject}.`,
    "Exposure means presence in the scanned artifact, not reachability or exploitability of the vulnerability in any running workload.",
    "No workload is named: no stored edge links a release to a workload.",
    "A finding is a detected exposure over stored evidence, not an observed compromise and not a verified modeled attack path."
  ];
  if (followedHop) {
    list.push(`Followed hop: the scan ran against ${followedHop.intermediate ? followedHop.intermediate.id : "unknown"}, which CONTAINS ${affectedId} (edge ${followedHop.edgeId}); the finding is formed on the release through this one stored hop, not as a direct scan of the release.`);
  }
  return list;
}
var WORKLOAD_UNKNOWN = {
  missing_link: "release -> workload",
  reason: "No stored edge links this release to a workload; the release\u2019s blast radius on workloads cannot be determined from stored evidence.",
  would_need: "CONTAINS or DEPENDS_ON edge from a workload to this release"
};
function deriveExposureFindings(graph2) {
  const emptyCoverage = {
    instanceFindings: 0,
    releaseFindings: 0,
    findingsViaFollowedHop: 0,
    ambiguousAttributions: 0,
    duplicatePathsMerged: 0,
    excludedChainLinks: 0,
    unresolvedChainLinks: 0,
    scannedWithoutRelease: 0
  };
  const fail = (inputError, limitError = false) => ({
    findings: [],
    coverage: { ...emptyCoverage },
    inputError,
    limitError
  });
  if (!graph2 || typeof graph2 !== "object") return fail("Exposure correlation needs an inventory security-graph response object");
  const nodesIn = asArray(graph2.nodes);
  const edgesIn = asArray(graph2.edges);
  if (!Array.isArray(graph2.nodes) || !Array.isArray(graph2.edges)) {
    return fail("Inventory security-graph response needs list \u2018nodes\u2019 and \u2018edges\u2019");
  }
  if (graph2.schema_version !== SUPPORTED_SCHEMA_VERSION) {
    return fail(`Unsupported security-graph schema version: ${String(graph2.schema_version)} (this correlator supports ${SUPPORTED_SCHEMA_VERSION})`);
  }
  if (graph2.scope !== SUPPORTED_SCOPE) {
    return fail(`Unsupported security-graph scope: ${String(graph2.scope)} (this correlator takes an inventory security graph, scope \u2018${SUPPORTED_SCOPE}\u2019)`);
  }
  const nodes = /* @__PURE__ */ new Map();
  let unparsable = 0;
  let duplicates = 0;
  for (const raw of nodesIn) {
    if (!raw || typeof raw.type !== "string" || typeof raw.id !== "string") {
      unparsable += 1;
      continue;
    }
    const key = nodeKey(raw.type, raw.id);
    if (nodes.has(key)) {
      duplicates += 1;
      continue;
    }
    nodes.set(key, raw);
  }
  void unparsable;
  void duplicates;
  const affects = [];
  const contains = [];
  const hasScan = [];
  const hasScanScanned = [];
  const resourceContains = [];
  const excluded = [];
  let nonReleaseHasScan = 0;
  for (const raw of edgesIn) {
    if (!raw || typeof raw.type !== "string" || !raw.source || !raw.target || typeof raw.source.type !== "string" || typeof raw.source.id !== "string" || typeof raw.target.type !== "string" || typeof raw.target.id !== "string") {
      unparsable += 1;
      continue;
    }
    const sourceKey = nodeKey(raw.source.type, raw.source.id);
    const relType = raw.type;
    let role = null;
    if (relType === "AFFECTS" && raw.source.type === "ADVISORY" && raw.target.type === "COMPONENT") role = "affects";
    else if (relType === "CONTAINS" && raw.source.type === "SBOM_SCAN" && raw.target.type === "COMPONENT") role = "contains";
    else if (relType === "HAS_SCAN" && raw.source.type === "RESOURCE" && raw.target.type === "SBOM_SCAN") role = "has_scan";
    else if (relType === "CONTAINS" && raw.source.type === "RESOURCE" && raw.target.type === "RESOURCE") role = "resource_contains";
    if (role === null) continue;
    if (role === "resource_contains") {
      resourceContains.push(raw);
      continue;
    }
    if (raw.status !== "active") {
      excluded.push({
        edge_id: typeof raw.id === "string" ? raw.id : null,
        rel_type: relType,
        status: raw.status,
        reason: `Only active edges form an exposure chain; a ${raw.status} edge is historical, not current evidence.`
      });
      continue;
    }
    if (role === "affects") affects.push(raw);
    else if (role === "contains") contains.push(raw);
    else {
      const sourceNode = nodes.get(sourceKey);
      if (!sourceNode || sourceNode.kind !== RELEASE_KIND) {
        nonReleaseHasScan += 1;
        hasScanScanned.push(raw);
        continue;
      }
      hasScan.push(raw);
    }
  }
  void nonReleaseHasScan;
  const scansForComponent = /* @__PURE__ */ new Map();
  for (const e of contains) {
    const list = scansForComponent.get(nodeKey(e.target.type, e.target.id)) ?? [];
    list.push(e);
    scansForComponent.set(nodeKey(e.target.type, e.target.id), list);
  }
  const releasesForScan = /* @__PURE__ */ new Map();
  for (const e of hasScan) {
    const list = releasesForScan.get(nodeKey(e.target.type, e.target.id)) ?? [];
    list.push(e);
    releasesForScan.set(nodeKey(e.target.type, e.target.id), list);
  }
  const scannedForScan = /* @__PURE__ */ new Map();
  for (const e of hasScanScanned) {
    const list = scannedForScan.get(nodeKey(e.target.type, e.target.id)) ?? [];
    list.push(e);
    scannedForScan.set(nodeKey(e.target.type, e.target.id), list);
  }
  const unresolved = [];
  const unresolvedEdge = (edge, role, reason) => {
    unresolved.push({ edge_id: typeof edge.id === "string" ? edge.id : null, rel_type: edge.type, role, reason });
  };
  const excludedEdge = (edge, reason) => {
    excluded.push({ edge_id: typeof edge.id === "string" ? edge.id : null, rel_type: edge.type, status: edge.status, reason });
  };
  const followedHops = /* @__PURE__ */ new Map();
  const scannedWithoutRelease = [];
  let containsNotToRelease = 0;
  const seenFollowedEdge = /* @__PURE__ */ new Set();
  for (const [scanKey, scannedEdges] of scannedForScan) {
    for (const scannedEdge of scannedEdges) {
      const resourceKey = nodeKey(scannedEdge.source.type, scannedEdge.source.id);
      const hopsForScan = followedHops.get(scanKey);
      if (hopsForScan?.has(resourceKey) || scannedWithoutRelease.some(
        (entry) => entry.scan_id === scannedEdge.target.id && entry.resource_id === scannedEdge.source.id
      )) continue;
      let foundHop = false;
      for (const containsEdge of resourceContains) {
        const sourceKey = nodeKey(containsEdge.source.type, containsEdge.source.id);
        if (sourceKey !== resourceKey) continue;
        const targetKey = nodeKey(containsEdge.target.type, containsEdge.target.id);
        const targetNode = nodes.get(targetKey);
        if (!targetNode) {
          if (typeof containsEdge.id === "string" && !seenFollowedEdge.has(containsEdge.id)) {
            seenFollowedEdge.add(containsEdge.id);
            unresolvedEdge(containsEdge, "followed_contains", "Release node absent from the response; the followed hop cannot be correlated.");
          }
          continue;
        }
        if (targetNode.kind !== RELEASE_KIND) {
          if (typeof containsEdge.id === "string" && !seenFollowedEdge.has(containsEdge.id)) {
            seenFollowedEdge.add(containsEdge.id);
            containsNotToRelease += 1;
          }
          continue;
        }
        if (containsEdge.status !== "active") {
          if (typeof containsEdge.id === "string" && !seenFollowedEdge.has(containsEdge.id)) {
            seenFollowedEdge.add(containsEdge.id);
            excludedEdge(containsEdge, `Only active edges form an exposure chain; a ${containsEdge.status} followed hop is historical, not current evidence.`);
          }
          continue;
        }
        const perScan = followedHops.get(scanKey) ?? /* @__PURE__ */ new Map();
        const hops = perScan.get(resourceKey) ?? [];
        hops.push({ edge: containsEdge, releaseKey: targetKey });
        perScan.set(resourceKey, hops);
        followedHops.set(scanKey, perScan);
        foundHop = true;
      }
      if (!foundHop && !followedHops.get(scanKey)?.has(resourceKey)) {
        scannedWithoutRelease.push({
          scan_id: scannedEdge.target.id,
          resource_id: scannedEdge.source.id,
          has_scan_edge_id: typeof scannedEdge.id === "string" ? scannedEdge.id : null,
          reason: "The scanned resource has no active CONTAINS edge to a release artifact; the scan cannot be followed onto a release."
        });
      }
    }
  }
  void containsNotToRelease;
  const directReleasesByScan = /* @__PURE__ */ new Map();
  for (const e of hasScan) {
    const set = directReleasesByScan.get(nodeKey(e.target.type, e.target.id)) ?? /* @__PURE__ */ new Set();
    set.add(nodeKey(e.source.type, e.source.id));
    directReleasesByScan.set(nodeKey(e.target.type, e.target.id), set);
  }
  const followedSetsByScan = /* @__PURE__ */ new Map();
  for (const [scanKey, perResource] of followedHops) {
    const sets = /* @__PURE__ */ new Map();
    for (const [resourceKey, hops] of perResource) {
      sets.set(resourceKey, new Set(hops.map((h) => h.releaseKey)));
    }
    followedSetsByScan.set(scanKey, sets);
  }
  const scanAmbiguity = /* @__PURE__ */ new Map();
  for (const scanKey of /* @__PURE__ */ new Set([...directReleasesByScan.keys(), ...followedSetsByScan.keys()])) {
    const direct = directReleasesByScan.get(scanKey) ?? /* @__PURE__ */ new Set();
    const sets = followedSetsByScan.get(scanKey) ?? /* @__PURE__ */ new Map();
    const distinct = new Set([...sets.values()].map((s) => [...s].sort().join(",")));
    const followedCandidates = /* @__PURE__ */ new Set();
    for (const releases of sets.values()) for (const key of releases) followedCandidates.add(key.split("|").slice(1).join("|"));
    scanAmbiguity.set(scanKey, {
      directAmbiguous: direct.size >= 2,
      directCandidates: [...direct].map((k) => k.split("|").slice(1).join("|")).sort(),
      followedAmbiguous: distinct.size > 1,
      followedCandidates: [...followedCandidates].sort()
    });
  }
  const noAmbiguity = { directAmbiguous: false, directCandidates: [], followedAmbiguous: false, followedCandidates: [] };
  const protectsByResource = /* @__PURE__ */ new Map();
  for (const e of edgesIn) {
    if (!e || e.type !== "PROTECTS" || e.source?.type !== "CONTRACT" || e.target?.type !== "RESOURCE") continue;
    if (e.status !== "active") continue;
    const list = protectsByResource.get(e.target.id) ?? [];
    list.push(e);
    protectsByResource.set(e.target.id, list);
  }
  const findingsByKey = /* @__PURE__ */ new Map();
  const pathsByKey = /* @__PURE__ */ new Map();
  let duplicatePathsMerged = 0;
  const ambiguousAttributions = [];
  const seenAmbiguity = /* @__PURE__ */ new Set();
  const recordAlternate = (finding, current, next) => {
    duplicatePathsMerged += 1;
    const edgeIds = next.edgeIds.join(",");
    const seen = /* @__PURE__ */ new Set([current.edgeIds.join(","), ...finding.alternatePaths.map((p) => p.edgeIds.join(","))]);
    if (seen.has(edgeIds)) return;
    if (finding.alternatePaths.length >= MAX_ALTERNATE_PATHS) {
      finding.alternatePathsTruncated = true;
      return;
    }
    finding.alternatePaths.push(next);
  };
  const placeFinding = (chainKey, finding, path) => {
    const existing = findingsByKey.get(chainKey);
    if (!existing) {
      findingsByKey.set(chainKey, finding);
      pathsByKey.set(chainKey, path);
      return;
    }
    if (path.followedHop === null && existing.followedHop !== null) {
      recordAlternate(finding, path, pathsByKey.get(chainKey));
      findingsByKey.set(chainKey, finding);
      pathsByKey.set(chainKey, path);
      return;
    }
    recordAlternate(existing, pathsByKey.get(chainKey), path);
  };
  const buildFinding = (chain, advisoryKey, componentKey, scanKey, affectedKey, scannedKey, advisoryNode, componentNode, affectedNode, scannedNode, level, followedHop, releaseAttribution) => {
    const freshness = chain.some((e) => e.freshness === "stale") ? "stale" : "fresh";
    const roles = ["affects", "contains", "has_scan", "followed_contains"].slice(0, chain.length);
    const edgeFreshness = {};
    const provenance = {};
    roles.forEach((role, i) => {
      edgeFreshness[role] = typeof chain[i].freshness === "string" ? chain[i].freshness : "unknown";
      provenance[role] = provenanceClassification(chain[i]);
    });
    const provenanceClasses = [...new Set(Object.values(provenance))].sort();
    let firstRecordedAt = null;
    let lastVerifiedAt = null;
    for (const e of chain) {
      const p = e.provenance;
      if (p && typeof p.first_recorded_at === "string" && (!firstRecordedAt || p.first_recorded_at < firstRecordedAt)) firstRecordedAt = p.first_recorded_at;
      if (p && typeof p.last_verified_at === "string" && (!lastVerifiedAt || p.last_verified_at > lastVerifiedAt)) lastVerifiedAt = p.last_verified_at;
    }
    const protectingContracts = [];
    const seenContracts = /* @__PURE__ */ new Set();
    for (const pe of protectsByResource.get(scannedKey.split("|").slice(1).join("|")) ?? []) {
      const contract = nodes.get(nodeKey("CONTRACT", pe.source.id));
      if (contract && !seenContracts.has(contract.id)) {
        seenContracts.add(contract.id);
        protectingContracts.push(contract);
      }
    }
    const unknownLegs = [{ ...WORKLOAD_UNKNOWN }];
    if (releaseAttribution.status === "unknown" && releaseAttribution.reason) {
      unknownLegs.push({ missing_link: "release attribution", reason: releaseAttribution.reason, would_need: releaseAttribution.wouldNeed ?? "A CONTAINS edge from the scanned resource to a release_artifact." });
    } else if (releaseAttribution.status === "ambiguous" && releaseAttribution.reason) {
      unknownLegs.push({ missing_link: "release attribution", reason: releaseAttribution.reason, would_need: releaseAttribution.wouldNeed ?? "A single deployment link that identifies which release the scan was of." });
    }
    return {
      id: [advisoryKey, componentKey, scanKey, affectedKey].map((k) => k.split("|").slice(1).join("|")).join("|"),
      level,
      affected: affectedNode,
      advisory: advisoryNode,
      severity: severityOf(advisoryNode),
      fixedVersion: typeof nodeAttr(advisoryNode, "fixed_version") === "string" ? nodeAttr(advisoryNode, "fixed_version") : null,
      component: componentNode,
      scan: nodes.get(scanKey) ?? null,
      scannedResource: scannedNode,
      followedHop,
      protectingContracts,
      releaseAttribution,
      unknownLegs,
      assumptions: assumptionsFor(level, followedHop, affectedKey.split("|").slice(1).join("|")),
      statement: modeledStatement(level),
      freshness,
      edgeFreshness,
      provenance,
      provenanceClasses,
      firstRecordedAt,
      lastVerifiedAt,
      edgeCount: chain.length,
      chainEdgeIds: chain.map((e) => typeof e.id === "string" ? e.id : ""),
      alternatePaths: [],
      alternatePathsTruncated: false
    };
  };
  const sortedById = (list) => [...list].sort((a, b) => edgeSortKey(a).localeCompare(edgeSortKey(b)));
  for (const affectsEdge of sortedById(affects)) {
    const advisoryKey = nodeKey(affectsEdge.source.type, affectsEdge.source.id);
    const componentKey = nodeKey(affectsEdge.target.type, affectsEdge.target.id);
    const advisoryNode = nodes.get(advisoryKey) ?? null;
    const componentNode = nodes.get(componentKey) ?? null;
    if (!advisoryNode) {
      unresolvedEdge(affectsEdge, "affects", "Advisory node absent from the response; the edge cannot be correlated.");
      continue;
    }
    if (!componentNode) {
      unresolvedEdge(affectsEdge, "affects", "Component node absent from the response; the edge cannot be correlated.");
      continue;
    }
    for (const containsEdge of sortedById(scansForComponent.get(componentKey) ?? [])) {
      const scanKey = nodeKey(containsEdge.source.type, containsEdge.source.id);
      const scanNode = nodes.get(scanKey) ?? null;
      if (!scanNode) {
        unresolvedEdge(containsEdge, "contains", "Scan node absent from the response; the edge cannot be correlated.");
        continue;
      }
      const ambiguity = scanAmbiguity.get(scanKey) ?? noAmbiguity;
      if (ambiguity.directAmbiguous || ambiguity.followedAmbiguous) {
        const ambKey = [advisoryKey, componentKey, scanKey].map((k) => k.split("|").slice(1).join("|")).join("|");
        if (!seenAmbiguity.has(ambKey)) {
          seenAmbiguity.add(ambKey);
          const kind = ambiguity.directAmbiguous && ambiguity.followedAmbiguous ? "both" : ambiguity.directAmbiguous ? "direct" : "followed";
          ambiguousAttributions.push({
            advisory_id: advisoryKey.split("|").slice(1).join("|"),
            component_id: componentKey.split("|").slice(1).join("|"),
            scan_id: scanKey.split("|").slice(1).join("|"),
            kind,
            candidates: [.../* @__PURE__ */ new Set([...ambiguity.directCandidates, ...ambiguity.followedCandidates])].sort(),
            reason: "The deployment evidence disagrees about which release this scan was of; no release is guessed."
          });
        }
      }
      if (!ambiguity.directAmbiguous) {
        for (const hasScanEdge of sortedById(releasesForScan.get(scanKey) ?? [])) {
          const releaseKey = nodeKey(hasScanEdge.source.type, hasScanEdge.source.id);
          const releaseNode = nodes.get(releaseKey) ?? null;
          if (!releaseNode) {
            unresolvedEdge(hasScanEdge, "has_scan", "Release node absent from the response; the edge cannot be correlated.");
            continue;
          }
          const chainKey = [advisoryKey, componentKey, scanKey, releaseKey].map((k) => k.split("|").slice(1).join("|")).join("|");
          const finding = buildFinding(
            [affectsEdge, containsEdge, hasScanEdge],
            advisoryKey,
            componentKey,
            scanKey,
            releaseKey,
            releaseKey,
            advisoryNode,
            componentNode,
            releaseNode,
            releaseNode,
            "release",
            null,
            { status: "attributed", releases: [releaseKey.split("|").slice(1).join("|")], candidates: [], reason: "Direct HAS_SCAN edge from the release to the scan.", wouldNeed: null }
          );
          placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop: null });
        }
      }
      for (const scannedEdge of sortedById(scannedForScan.get(scanKey) ?? [])) {
        const resourceKey = nodeKey(scannedEdge.source.type, scannedEdge.source.id);
        const resourceNode = nodes.get(resourceKey) ?? null;
        if (!resourceNode) {
          unresolvedEdge(scannedEdge, "has_scan", "Scanned resource node absent from the response; the edge cannot be correlated.");
          continue;
        }
        const hops = followedHops.get(scanKey)?.get(resourceKey) ?? [];
        if (ambiguity.followedAmbiguous) {
          const chainKey = [advisoryKey, componentKey, scanKey, resourceKey].map((k) => k.split("|").slice(1).join("|")).join("|");
          const finding = buildFinding(
            [affectsEdge, containsEdge, scannedEdge],
            advisoryKey,
            componentKey,
            scanKey,
            resourceKey,
            resourceKey,
            advisoryNode,
            componentNode,
            resourceNode,
            resourceNode,
            "instance",
            null,
            {
              status: "ambiguous",
              releases: [],
              candidates: ambiguity.followedCandidates,
              reason: "Two or more scanned resources for this scan yield different release sets; the scan\u2019s deployment cannot be determined from stored evidence.",
              wouldNeed: "A single deployment link that identifies which release the scan was of."
            }
          );
          placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop: null });
        } else if (hops.length) {
          for (const hop of [...hops].sort((a, b) => edgeSortKey(a.edge).localeCompare(edgeSortKey(b.edge)))) {
            const releaseNode = nodes.get(hop.releaseKey) ?? null;
            if (!releaseNode) continue;
            const chainKey = [advisoryKey, componentKey, scanKey, hop.releaseKey].map((k) => k.split("|").slice(1).join("|")).join("|");
            const followedHop = {
              intermediate: resourceNode,
              edgeId: typeof hop.edge.id === "string" ? hop.edge.id : "",
              relType: "CONTAINS"
            };
            const finding = buildFinding(
              [affectsEdge, containsEdge, scannedEdge, hop.edge],
              advisoryKey,
              componentKey,
              scanKey,
              hop.releaseKey,
              resourceKey,
              advisoryNode,
              componentNode,
              releaseNode,
              resourceNode,
              "release",
              followedHop,
              {
                status: "attributed",
                releases: [hop.releaseKey.split("|").slice(1).join("|")],
                candidates: [],
                reason: `One stored CONTAINS edge from the scanned resource ${resourceKey.split("|").slice(1).join("|")} to the release.`,
                wouldNeed: null
              }
            );
            placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop });
          }
        } else {
          const chainKey = [advisoryKey, componentKey, scanKey, resourceKey].map((k) => k.split("|").slice(1).join("|")).join("|");
          const finding = buildFinding(
            [affectsEdge, containsEdge, scannedEdge],
            advisoryKey,
            componentKey,
            scanKey,
            resourceKey,
            resourceKey,
            advisoryNode,
            componentNode,
            resourceNode,
            resourceNode,
            "instance",
            null,
            {
              status: "unknown",
              releases: [],
              candidates: [],
              reason: "The scanned resource has no active CONTAINS edge to a release artifact; the scan cannot be followed onto a release.",
              wouldNeed: `CONTAINS edge from ${resourceKey.split("|").slice(1).join("|")} to a release_artifact.`
            }
          );
          placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop: null });
        }
      }
    }
  }
  if (findingsByKey.size > MAX_FINDINGS) {
    return {
      findings: [],
      coverage: { ...emptyCoverage, excludedChainLinks: excluded.length, unresolvedChainLinks: unresolved.length, scannedWithoutRelease: scannedWithoutRelease.length },
      inputError: null,
      limitError: true
    };
  }
  const findings = [...findingsByKey.keys()].sort().map((k) => findingsByKey.get(k));
  return {
    findings,
    coverage: {
      instanceFindings: findings.filter((f) => f.level === "instance").length,
      releaseFindings: findings.filter((f) => f.level === "release").length,
      findingsViaFollowedHop: findings.filter((f) => f.followedHop !== null).length,
      ambiguousAttributions: ambiguousAttributions.length,
      duplicatePathsMerged,
      excludedChainLinks: excluded.length,
      unresolvedChainLinks: unresolved.length,
      scannedWithoutRelease: scannedWithoutRelease.length
    },
    inputError: null,
    limitError: false
  };
}
var WORKLOAD_KINDS = /* @__PURE__ */ new Set(["ec2_instance", "ebs_volume", "container"]);
var WORKLOAD_EDGE_TYPES = /* @__PURE__ */ new Set(["CONTAINS", "DEPENDS_ON"]);
var RADIUS_BUCKETS = ["components", "scans", "releases", "workloads", "contracts", "analyses"];
var MAX_MEMBERS = 500;
function mergeEdgeIds(current, extra) {
  return [.../* @__PURE__ */ new Set([...current, ...extra])].sort();
}
function freshnessOf(edgeIds, byId) {
  return edgeIds.some((id) => byId.get(id)?.freshness === "stale") ? "stale" : "fresh";
}
function deriveBlastRadius(graph2, advisoryId) {
  const fail = (inputError, limitError = false) => ({ radius: null, inputError, limitError });
  if (!advisoryId || typeof advisoryId !== "string") return fail("blast_radius needs a non-empty advisory_id.");
  const correlation2 = deriveExposureFindings(graph2);
  if (correlation2.inputError) return fail(correlation2.inputError);
  if (correlation2.limitError) return fail(null, true);
  const findings = correlation2.findings.filter((f) => f.advisory?.id === advisoryId);
  const nodes = /* @__PURE__ */ new Map();
  for (const n of asArray(graph2.nodes)) {
    if (n && typeof n.type === "string" && typeof n.id === "string" && !nodes.has(nodeKey(n.type, n.id))) {
      nodes.set(nodeKey(n.type, n.id), n);
    }
  }
  const byId = /* @__PURE__ */ new Map();
  const byTarget = /* @__PURE__ */ new Map();
  for (const e of asArray(graph2.edges)) {
    if (!e || typeof e !== "object") continue;
    if (typeof e.id === "string" && !byId.has(e.id)) byId.set(e.id, e);
    if (e.target && typeof e.target.type === "string" && typeof e.target.id === "string") {
      const key = nodeKey(e.target.type, e.target.id);
      const list = byTarget.get(key) ?? [];
      list.push(e);
      byTarget.set(key, list);
    }
  }
  const components = /* @__PURE__ */ new Map();
  const scans = /* @__PURE__ */ new Map();
  const releases = /* @__PURE__ */ new Map();
  let excludedNonActive = 0;
  let unresolved = 0;
  for (const finding of findings) {
    const chainIds = finding.chainEdgeIds;
    const affectsId = chainIds.length > 0 ? chainIds[0] : null;
    const affectsFreshness = finding.edgeFreshness["affects"] ?? "fresh";
    const componentId = finding.component?.id ?? "";
    const component = components.get(componentId) ?? {
      id: componentId,
      name: finding.component ? attrTextOrNull(finding.component, "name") : null,
      version: finding.component ? attrTextOrNull(finding.component, "version") : null,
      ecosystem: finding.component ? attrTextOrNull(finding.component, "ecosystem") : null,
      evidenceEdgeIds: [],
      freshness: "fresh"
    };
    if (affectsId) component.evidenceEdgeIds = mergeEdgeIds(component.evidenceEdgeIds, [affectsId]);
    if (affectsFreshness === "stale") component.freshness = "stale";
    components.set(componentId, component);
    const scanId = finding.scan?.id ?? "";
    const scanMember = scans.get(scanId) ?? { id: scanId, evidenceEdgeIds: [], freshness: "fresh" };
    const scanEdges = chainIds.slice(1, 3).filter((id) => id !== null && id !== void 0 && id !== "");
    scanMember.evidenceEdgeIds = mergeEdgeIds(scanMember.evidenceEdgeIds, scanEdges);
    if (freshnessOf(scanEdges, byId) === "stale") scanMember.freshness = "stale";
    scans.set(scanId, scanMember);
    if (finding.level === "release" && finding.affected) {
      const releaseId = finding.affected.id;
      const release = releases.get(releaseId) ?? {
        id: releaseId,
        evidenceEdgeIds: [],
        findingIds: [],
        freshness: "fresh"
      };
      release.evidenceEdgeIds = mergeEdgeIds(release.evidenceEdgeIds, chainIds);
      release.findingIds = mergeEdgeIds(release.findingIds, [finding.id]);
      if (finding.freshness === "stale") release.freshness = "stale";
      releases.set(releaseId, release);
    }
  }
  const releaseIds = [...releases.keys()].sort();
  const workloads = /* @__PURE__ */ new Map();
  const contracts = /* @__PURE__ */ new Map();
  const analyses = /* @__PURE__ */ new Map();
  const followContracts = (targetId, targetType, relTypes, sourceType) => {
    for (const edge of byTarget.get(nodeKey(targetType, targetId)) ?? []) {
      if (!relTypes.has(edge.type)) continue;
      if (edge.source?.type !== sourceType) continue;
      if (edge.status !== "active") {
        excludedNonActive += 1;
        continue;
      }
      const sourceNode = nodes.get(nodeKey(sourceType, edge.source.id));
      if (!sourceNode) {
        unresolved += 1;
        continue;
      }
      const member = contracts.get(edge.source.id) ?? {
        id: edge.source.id,
        evidenceEdgeIds: [],
        releaseIds: [],
        freshness: "fresh"
      };
      member.evidenceEdgeIds = mergeEdgeIds(member.evidenceEdgeIds, edge.id ? [edge.id] : []);
      member.releaseIds = mergeEdgeIds(member.releaseIds, [targetId]);
      if (edge.freshness === "stale") member.freshness = "stale";
      contracts.set(edge.source.id, member);
    }
  };
  const followAnalyses = (targetId, targetType, relTypes, sourceType) => {
    for (const edge of byTarget.get(nodeKey(targetType, targetId)) ?? []) {
      if (!relTypes.has(edge.type)) continue;
      if (edge.source?.type !== sourceType) continue;
      if (edge.status !== "active") {
        excludedNonActive += 1;
        continue;
      }
      const sourceNode = nodes.get(nodeKey(sourceType, edge.source.id));
      if (!sourceNode) {
        unresolved += 1;
        continue;
      }
      const member = analyses.get(edge.source.id) ?? {
        id: edge.source.id,
        evidenceEdgeIds: [],
        contractIds: [],
        freshness: "fresh"
      };
      member.evidenceEdgeIds = mergeEdgeIds(member.evidenceEdgeIds, edge.id ? [edge.id] : []);
      member.contractIds = mergeEdgeIds(member.contractIds, [targetId]);
      if (edge.freshness === "stale") member.freshness = "stale";
      analyses.set(edge.source.id, member);
    }
  };
  for (const releaseId of releaseIds) {
    for (const edge of byTarget.get(nodeKey("RESOURCE", releaseId)) ?? []) {
      if (!WORKLOAD_EDGE_TYPES.has(edge.type)) continue;
      if (edge.source?.type !== "RESOURCE") continue;
      if (edge.status !== "active") {
        excludedNonActive += 1;
        continue;
      }
      const sourceNode = nodes.get(nodeKey("RESOURCE", edge.source.id));
      if (!sourceNode) {
        unresolved += 1;
        continue;
      }
      if (!WORKLOAD_KINDS.has(sourceNode.kind ?? "")) continue;
      const member = workloads.get(edge.source.id) ?? {
        id: edge.source.id,
        kind: sourceNode.kind ?? null,
        evidenceEdgeIds: [],
        releaseIds: [],
        freshness: "fresh"
      };
      member.evidenceEdgeIds = mergeEdgeIds(member.evidenceEdgeIds, edge.id ? [edge.id] : []);
      member.releaseIds = mergeEdgeIds(member.releaseIds, [releaseId]);
      if (edge.freshness === "stale") member.freshness = "stale";
      workloads.set(edge.source.id, member);
    }
  }
  for (const releaseId of releaseIds) {
    followContracts(releaseId, "RESOURCE", /* @__PURE__ */ new Set(["PROTECTS"]), "CONTRACT");
  }
  for (const contractId of [...contracts.keys()].sort()) {
    followAnalyses(contractId, "CONTRACT", /* @__PURE__ */ new Set(["ASSESSES"]), "ANALYSIS");
  }
  const affected = {
    components: [...components.values()].sort((a, b) => a.id.localeCompare(b.id)),
    scans: [...scans.values()].sort((a, b) => a.id.localeCompare(b.id)),
    releases: [...releases.values()].sort((a, b) => a.id.localeCompare(b.id)),
    workloads: [...workloads.values()].sort((a, b) => a.id.localeCompare(b.id)),
    contracts: [...contracts.values()].sort((a, b) => a.id.localeCompare(b.id)),
    analyses: [...analyses.values()].sort((a, b) => a.id.localeCompare(b.id))
  };
  const members = {
    components: affected.components.length,
    scans: affected.scans.length,
    releases: affected.releases.length,
    workloads: affected.workloads.length,
    contracts: affected.contracts.length,
    analyses: affected.analyses.length
  };
  const totalMembers = RADIUS_BUCKETS.reduce((sum, b) => sum + members[b], 0);
  if (totalMembers > MAX_MEMBERS) {
    return fail(null, true);
  }
  const unknown2 = [];
  if (!nodes.has(nodeKey("ADVISORY", advisoryId))) {
    unknown2.push({
      missing_link: "entity record",
      reason: "Could not resolve the entity in this graph",
      would_need: "A saved record with this canonical identity"
    });
  }
  if (!affected.workloads.length) {
    unknown2.push({
      missing_link: "release -> workload",
      reason: "Evidence could not establish an affected workload",
      would_need: "CONTAINS or DEPENDS_ON edge from a workload to the release"
    });
  }
  if (!affected.contracts.length && !affected.analyses.length) {
    unknown2.push({
      missing_link: "advisory -> contract/analysis",
      reason: "Evidence could not establish an affected assessment",
      would_need: "An evidenced release-to-workload and recovery contract relationship"
    });
  }
  const hasRelease = findings.some((f) => f.level === "release");
  const statement = modeledStatement(hasRelease || !findings.length ? "release" : "instance");
  const note = findings.length ? null : `No findings for advisory ${advisoryId}; nothing to put in the radius.`;
  const advisoryFreshness = findings.some((f) => (f.edgeFreshness["affects"] ?? "fresh") === "stale") ? "stale" : "fresh";
  return {
    radius: {
      schemaVersion: SUPPORTED_SCHEMA_VERSION,
      scope: "vulnerability_blast_radius",
      advisoryId,
      advisoryFreshness,
      affected,
      unknown: unknown2,
      statement,
      assumptions: findings.length ? findings[0].assumptions : [
        "The component version recorded in the scan is the version present in the scanned release artifact.",
        "Exposure means presence in the scanned artifact, not reachability or exploitability of the vulnerability in any running workload.",
        "No workload is named: no stored edge links a release to a workload.",
        "A finding is a detected exposure over stored evidence, not an observed compromise and not a verified modeled attack path."
      ],
      note,
      coverage: {
        findings: findings.length,
        members,
        excludedNonActiveEdges: excludedNonActive,
        unresolvedLinks: unresolved
      }
    },
    inputError: null,
    limitError: false
  };
}
function radiusAdvisoryRows(graph2) {
  const nodes = asArray(graph2.nodes);
  const advisories = nodes.filter((n) => n?.type === "ADVISORY").sort((a, b) => a.id.localeCompare(b.id));
  return advisories.map((advisory) => {
    const { radius } = deriveBlastRadius(graph2, advisory.id);
    const counts = radius?.coverage.members ?? {
      components: 0,
      scans: 0,
      releases: 0,
      workloads: 0,
      contracts: 0,
      analyses: 0
    };
    return {
      id: advisory.id,
      advisory,
      severity: severityOf(advisory),
      fixedVersion: typeof nodeAttr(advisory, "fixed_version") === "string" ? nodeAttr(advisory, "fixed_version") : null,
      releaseCount: counts.releases,
      workloadCount: counts.workloads,
      contractCount: counts.contracts,
      analysisCount: counts.analyses,
      memberCount: radius?.coverage.members ? RADIUS_BUCKETS.reduce((s, b) => s + counts[b], 0) : 0,
      freshness: radius?.advisoryFreshness ?? "unknown",
      unknownCount: radius?.unknown.length ?? 0,
      radius
    };
  });
}
var MAX_SET_SIZE = 3;
var MAX_SETS = 500;
var MAX_EVALUATIONS = 1e4;
var CHAIN_ROLES = ["affects", "contains", "has_scan", "followed_contains"];
var CUT_SET_STATEMENT = "A cut set is a statement about stored evidence \u2014 which stored edges a finding depends on. It is NOT a recommendation to delete, invalidate, or remove any edge, and it is not an action to take.";
function shortFinding(finding) {
  return {
    id: finding.id,
    level: finding.level,
    advisoryId: finding.advisory?.id ?? "",
    affectedResource: finding.affected,
    releaseAttributionStatus: finding.releaseAttribution.status
  };
}
function cutAttributionNote(findings) {
  const unknown2 = findings.filter((f) => f.releaseAttribution.status === "unknown");
  const ambiguous = findings.filter((f) => f.releaseAttribution.status === "ambiguous");
  if (ambiguous.length) {
    return "The attribution of these findings is AMBIGUOUS: the deployment evidence disagrees about which release the scan was of. Cutting eliminates the instance finding(s) only; it says nothing about any release, and it does not resolve the ambiguity.";
  }
  if (unknown2.length) {
    return "The release attribution of these findings is UNKNOWN: no stored edge follows the scan onto a release. Cutting eliminates the instance finding(s) only; it says nothing about any release.";
  }
  return null;
}
function describeCutEdge(edge, role) {
  const sourceId = edge.source?.id ?? "";
  const targetId = edge.target?.id ?? "";
  const evidenceId = edge.provenance && typeof edge.provenance.evidence_id === "string" ? edge.provenance.evidence_id : null;
  const suffix = evidenceId ? ` (evidence ${evidenceId})` : "";
  if (role === "affects") return `the advisory link from ${sourceId} to component ${targetId}${suffix}`;
  if (role === "contains") return `the scan link from ${sourceId} to component ${targetId}${suffix}`;
  if (role === "has_scan") return `the scan link from ${sourceId} to scan ${targetId}${suffix}`;
  if (role === "followed_contains") return `the followed CONTAINS hop from ${sourceId} to release ${targetId}${suffix}`;
  return `the ${edge.type} edge ${edge.id}${suffix}`;
}
function graphWithoutEdges(graph2, edgeIds) {
  return {
    ...graph2,
    edges: asArray(graph2.edges).filter((e) => !(e && typeof e.id === "string" && edgeIds.has(e.id)))
  };
}
function combos(items, size) {
  if (size === 0) return [[]];
  if (size > items.length) return [];
  const out = [];
  const walk = (start, acc) => {
    if (acc.length === size) {
      out.push([...acc]);
      return;
    }
    for (let i = start; i <= items.length - (size - acc.length); i += 1) {
      acc.push(items[i]);
      walk(i + 1, acc);
      acc.pop();
    }
  };
  walk(0, []);
  return out;
}
function deriveCutSets(graph2, opts) {
  const fail = (inputError, limitError = false) => ({ result: null, inputError, limitError });
  const maxSetSize = opts.maxSetSize ?? MAX_SET_SIZE;
  const maxSets = opts.maxSets ?? MAX_SETS;
  const maxEvaluations = opts.maxEvaluations ?? MAX_EVALUATIONS;
  const advisoryId = opts.advisoryId ?? null;
  const findingIds = opts.findingIds ?? null;
  if (maxSetSize < 1) return fail("max_set_size must be at least 1.");
  if (maxSets < 1) return fail("max_sets must be at least 1.");
  if (maxEvaluations < 1) return fail("max_evaluations must be at least 1.");
  if (advisoryId === null === (findingIds === null)) {
    return fail("cut_sets needs exactly one target: advisory_id or finding_ids.");
  }
  const correlation2 = deriveExposureFindings(graph2);
  if (correlation2.inputError) return fail(correlation2.inputError);
  if (correlation2.limitError) return fail(null, true);
  const findings = correlation2.findings;
  let target;
  if (advisoryId !== null) {
    target = findings.filter((f) => f.advisory?.id === advisoryId);
  } else {
    const wanted = new Set(findingIds);
    const knownIds = new Set(findings.map((f) => f.id));
    const unknownIds = [...wanted].filter((id) => !knownIds.has(id)).sort();
    if (unknownIds.length) return fail(`Unknown finding id(s): ${unknownIds.join(", ")}.`);
    target = findings.filter((f) => wanted.has(f.id));
  }
  const targetIds = target.map((f) => f.id).sort();
  const targetSet = new Set(targetIds);
  const records = /* @__PURE__ */ new Map();
  for (const e of asArray(graph2.edges)) {
    if (e && typeof e.id === "string" && !records.has(e.id)) records.set(e.id, e);
  }
  const edgeRoles = /* @__PURE__ */ new Map();
  const uncuttable = [];
  const candidates = /* @__PURE__ */ new Set();
  for (const finding of target) {
    finding.chainEdgeIds.forEach((edgeId, i) => {
      const role = CHAIN_ROLES[i] ?? "affects";
      if (!edgeId) {
        uncuttable.push({
          role,
          relType: null,
          reason: "This chain edge has no id; it cannot be named in a cut set or removed by id."
        });
        return;
      }
      const record = records.get(edgeId);
      if (record && record.status === "active") candidates.add(edgeId);
      if (!edgeRoles.has(edgeId)) edgeRoles.set(edgeId, role);
    });
  }
  const candidateList = [...candidates].sort();
  let note = null;
  if (!target.length) {
    note = advisoryId !== null ? "No findings for this target; nothing to cut." : "No findings for the given ids; nothing to cut.";
  }
  let evaluations = 0;
  const evaluated = /* @__PURE__ */ new Map();
  const baselineIds = new Set(findings.map((f) => f.id));
  const rerunIds = (ids) => {
    const key = [...ids].sort().join(",");
    const cached = evaluated.get(key);
    if (cached) return cached;
    evaluations += 1;
    if (evaluations > maxEvaluations) return null;
    const rerun = deriveExposureFindings(graphWithoutEdges(graph2, ids));
    if (rerun.inputError || rerun.limitError) return /* @__PURE__ */ new Set();
    const result = new Set(rerun.findings.map((f) => f.id));
    evaluated.set(key, result);
    return result;
  };
  const eliminates = (ids) => {
    const result = rerunIds(ids);
    if (result === null) return null;
    return [...targetSet].every((id) => !result.has(id));
  };
  const isMinimal = (ids) => {
    const sorted = [...ids].sort();
    for (let size = 0; size < sorted.length; size += 1) {
      for (const combo of combos(sorted, size)) {
        const subset = new Set(combo);
        const result = eliminates(subset);
        if (result === null) return null;
        if (result) return false;
      }
    }
    return true;
  };
  const found = [];
  for (let size = 1; size <= maxSetSize; size += 1) {
    for (const combo of combos(candidateList, size)) {
      const comboSet = new Set(combo);
      if (found.some((known) => [...known].every((id) => comboSet.has(id)))) continue;
      const doesEliminate = eliminates(comboSet);
      if (doesEliminate === null) return fail(null, true);
      if (!doesEliminate) continue;
      const minimal = isMinimal(comboSet);
      if (minimal === null) return fail(null, true);
      if (!minimal) continue;
      found.push(comboSet);
      if (found.length > maxSets) {
        return fail(null, true);
      }
    }
  }
  const byId = new Map(findings.map((f) => [f.id, f]));
  const resultSets = [];
  for (const comboSet of found) {
    const edges = [...comboSet].sort().map((edgeId) => {
      const record = records.get(edgeId);
      const provenance = record.provenance;
      return {
        edgeId,
        relType: record.type,
        role: edgeRoles.get(edgeId) ?? "affects",
        evidenceId: provenance && typeof provenance.evidence_id === "string" ? provenance.evidence_id : null
      };
    });
    const eliminatedIds = [...baselineIds].filter((id) => !evaluated.get([...comboSet].sort().join(",")).has(id)).sort();
    const eliminated = eliminatedIds.map((id) => byId.get(id)).filter(Boolean);
    const descriptions = edges.map((e) => describeCutEdge(records.get(e.edgeId), e.role));
    const findingDescriptions = eliminated.map((f) => `${f.advisory?.id ?? ""} on ${f.affected?.id ?? ""} (${f.level})`);
    const meaning = `Removing ${descriptions.join("; ")} eliminates ${findingDescriptions.join("; ")}. Without ${descriptions[0]}, the chain cannot form. This describes which stored evidence the finding depends on; it is not a recommendation to delete, invalidate, or remove any edge.`;
    resultSets.push({
      edges,
      findingIds: eliminatedIds,
      targetFindingIds: targetIds,
      findings: eliminated.map(shortFinding),
      meaning,
      attributionNote: cutAttributionNote(eliminated),
      verified: { eliminates: true, minimal: true, byRerun: true }
    });
  }
  if (!found.length && target.length) {
    note = `No cut set of size <= ${maxSetSize} eliminates these ${target.length} finding(s); a larger set may be needed.`;
  }
  return {
    result: {
      schemaVersion: SUPPORTED_SCHEMA_VERSION,
      scope: "vulnerability_cut_sets",
      target: { advisoryId, findingIds: targetIds },
      findings: target.map(shortFinding),
      cutSets: resultSets,
      statement: CUT_SET_STATEMENT,
      attributionNote: cutAttributionNote(target),
      uncuttableChainEdges: uncuttable,
      note,
      evaluations
    },
    inputError: null,
    limitError: false
  };
}
function verifyCutSet(graph2, targetFindingIds, edgeIds) {
  const fail = (inputError) => ({ result: null, inputError });
  const targetIds = [...targetFindingIds];
  const cutIds = new Set(edgeIds);
  if (!targetIds.length) return fail("verify_cut_set needs at least one target finding id.");
  if (!cutIds.size) return fail("verify_cut_set needs at least one edge id.");
  const records = /* @__PURE__ */ new Map();
  for (const e of asArray(graph2.edges)) {
    if (e && typeof e.id === "string" && !records.has(e.id)) records.set(e.id, e);
  }
  for (const edgeId of [...cutIds].sort()) {
    const record = records.get(edgeId);
    if (!record) return fail(`Edge '${edgeId}' is not a stored edge of this graph.`);
    if (record.status !== "active") {
      return fail(`Edge '${edgeId}' is ${record.status}, not active; only active edges can be cut.`);
    }
  }
  const baseline = deriveExposureFindings(graph2);
  if (baseline.inputError) return fail(baseline.inputError);
  if (baseline.limitError) return fail("Exposure correlation exceeded its bound.");
  const baselineIds = new Set(baseline.findings.map((f) => f.id));
  const unknownIds = targetIds.filter((id) => !baselineIds.has(id)).sort();
  if (unknownIds.length) return fail(`Unknown finding id(s): ${unknownIds.join(", ")}.`);
  let evaluations = 0;
  const rerunWithout = (ids) => {
    evaluations += 1;
    const rerun2 = deriveExposureFindings(graphWithoutEdges(graph2, ids));
    return new Set(rerun2.findings.map((f) => f.id));
  };
  const targetSet = new Set(targetIds);
  const rerun = rerunWithout(cutIds);
  const surviving = [...targetSet].filter((id) => rerun.has(id)).sort();
  const eliminated = [...targetSet].filter((id) => !rerun.has(id)).sort();
  const eliminates = surviving.length === 0;
  const properSubsets = [];
  const sortedCut = [...cutIds].sort();
  for (let size = 0; size < sortedCut.length; size += 1) {
    for (const combo of combos(sortedCut, size)) properSubsets.push(new Set(combo));
  }
  let witness = null;
  for (const subset of properSubsets) {
    const ids = rerunWithout(subset);
    if ([...targetSet].every((id) => !ids.has(id))) {
      witness = [...subset].sort();
      break;
    }
  }
  return {
    result: {
      eliminates,
      minimal: eliminates && witness === null,
      eliminatedFindingIds: eliminated,
      survivingFindingIds: surviving,
      properSubsetsChecked: properSubsets.length,
      nonMinimalWitness: witness,
      evaluations
    },
    inputError: null
  };
}
function cutSetAdvisoryRows(graph2) {
  const nodes = asArray(graph2.nodes);
  const advisories = nodes.filter((n) => n?.type === "ADVISORY").sort((a, b) => a.id.localeCompare(b.id));
  return advisories.map((advisory) => {
    const { result } = deriveCutSets(graph2, { advisoryId: advisory.id });
    return {
      id: advisory.id,
      advisory,
      severity: severityOf(advisory),
      fixedVersion: typeof nodeAttr(advisory, "fixed_version") === "string" ? nodeAttr(advisory, "fixed_version") : null,
      findingCount: result?.findings.length ?? 0,
      setCount: result?.cutSets.length ?? 0,
      evaluations: result?.evaluations ?? 0,
      result
    };
  });
}
var ALLOWED_TRIPLES = /* @__PURE__ */ new Set([
  "RESOURCE|CONTAINS|RESOURCE",
  "SBOM_SCAN|CONTAINS|COMPONENT",
  "RESOURCE|DEPENDS_ON|RESOURCE",
  "RESOURCE|ENCRYPTED_BY|RESOURCE",
  "RESOURCE|STORED_IN|RESOURCE",
  "RESOURCE|BACKS_UP|RESOURCE",
  "CONTRACT|PROTECTS|RESOURCE",
  "CONTRACT|RECOVERS_VIA|PRINCIPAL",
  "ANALYSIS|ASSESSES|CONTRACT",
  "INVENTORY|EVIDENCES|ANALYSIS",
  "INVENTORY|EVIDENCES|EVIDENCE_REVIEW",
  "ADVISORY|AFFECTS|COMPONENT",
  "RESOURCE|HAS_SCAN|SBOM_SCAN",
  "ANALYSIS|SUPERSEDES|ANALYSIS",
  "INVENTORY|SUPERSEDES|INVENTORY",
  "EVIDENCE_MONITOR|MONITORS|ANALYSIS",
  "EVIDENCE_MONITOR|MONITORS|DATA_SOURCE",
  "EVIDENCE_MONITOR|MONITORS|EVIDENCE_SOURCE",
  "RESOURCE|COLLECTED_FROM|DATA_SOURCE",
  "SERVICE_IDENTITY|COLLECTED_FROM|DATA_SOURCE",
  "COLLECTION_RUN|COLLECTED_FROM|DATA_SOURCE",
  "INVENTORY|DERIVED_FROM|COLLECTION_RUN"
]);
var MAX_DELTA_EDGES = 500;
var MAX_AFFECTED_ADVISORIES = 20;
var COUNTERFACTUAL_ASSUMPTION = "This result is a counterfactual: the delta was applied to an in-memory copy of the graph only. Nothing in the store changed, and this is not saved evidence.";
var ASSUMPTIONS_ENVELOPE = [
  "The component version recorded in the scan is the version present in the scanned resource (for a release-level finding, in the attributed release artifact).",
  "Exposure means presence in the scanned resource or the attributed release, not reachability or exploitability of the vulnerability in any running workload.",
  "No workload is named: no stored edge links a release to a workload.",
  "A finding is a detected exposure over stored evidence, not an observed compromise and not a verified modeled attack path."
];
var COUNTERFACTUAL_STATEMENT = "Detected exposure over stored evidence \u2014 not an observed compromise and not a verified modeled attack path. The vulnerable component version is present in the scanned release artifact; this finding does not state that the vulnerability was reached, exploited, or that any workload is compromised.";
function pyRepr(value) {
  if (typeof value === "string") return `'${value.replace(/'/g, "\\'")}'`;
  if (value === null || value === void 0) return "None";
  return String(value);
}
function compareStringLists(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}
function storedEdgeIds(graph2) {
  const ids = /* @__PURE__ */ new Set();
  for (const e of asArray(graph2.edges)) {
    if (e && typeof e.id === "string") ids.add(e.id);
  }
  return ids;
}
function normalizeAddedEdge(edge, storedIds, nodes) {
  const fail = (error) => ({ edge: null, error });
  if (!edge || typeof edge !== "object" || Array.isArray(edge)) return fail("An added edge must be an edge object.");
  const e = edge;
  const edgeId = e.id;
  if (typeof edgeId !== "string" || !(edgeId.length >= 1 && edgeId.length <= 128)) {
    return fail("An added edge needs a non-empty string id.");
  }
  if (storedIds.has(edgeId)) {
    return fail(`Added edge '${edgeId}' is already stored; a hypothetical edge must not shadow a stored edge.`);
  }
  if (typeof e.type !== "string" || !e.type) {
    return fail(`Added edge '${edgeId}' needs a relationship type.`);
  }
  const endpoints = {};
  for (const side of ["source", "target"]) {
    const node = e[side];
    if (!node || typeof node !== "object" || Array.isArray(node)) {
      return fail(`Added edge '${edgeId}' needs a ${side} with a type and an id.`);
    }
    const n = node;
    if (typeof n.type !== "string" || typeof n.id !== "string" || !n.id) {
      return fail(`Added edge '${edgeId}' needs a ${side} with a type and an id.`);
    }
    if (!nodes.has(nodeKey(n.type, n.id))) {
      return fail("A hypothetical edge endpoint is absent from the graph.");
    }
    endpoints[side] = { type: n.type, id: n.id };
  }
  const triple = `${endpoints.source.type}|${e.type}|${endpoints.target.type}`;
  if (!ALLOWED_TRIPLES.has(triple)) {
    return fail("The hypothetical relationship is unsupported.");
  }
  const provenance = e.provenance;
  if (!provenance || typeof provenance !== "object" || Array.isArray(provenance)) {
    return fail(`Added edge '${edgeId}' carries no provenance; a hypothetical edge is rejected, not assumed.`);
  }
  const p = provenance;
  if (p.classification !== "assumption") {
    return fail(`Added edge '${edgeId}' must carry provenance 'assumption', not ${pyRepr(p.classification)}.`);
  }
  const producer = p.producer;
  if (typeof producer !== "string" || !(producer.length >= 1 && producer.length <= 128)) {
    return fail(`Added edge '${edgeId}' needs a named producer for the hypothetical.`);
  }
  const status = e.status === void 0 ? "active" : e.status;
  if (status !== "active") {
    return fail(`Added edge '${edgeId}' must be active; a superseded hypothetical edge would be inert.`);
  }
  const freshness = e.freshness === void 0 ? "fresh" : e.freshness;
  if (freshness !== "fresh" && freshness !== "stale") {
    return fail(`Added edge '${edgeId}' has freshness ${pyRepr(freshness)}; expected 'fresh' or 'stale'.`);
  }
  return {
    edge: {
      id: edgeId,
      type: e.type,
      source: endpoints.source,
      target: endpoints.target,
      status: "active",
      freshness,
      provenance: { classification: "assumption", producer, evidence_id: "hypothetical" }
    },
    error: null
  };
}
function stamped(findings) {
  return findings.map((f) => ({ ...f, counterfactual: true }));
}
function exposureSignature(payload) {
  const cutSets = {};
  for (const advisoryId of Object.keys(payload.cutSets).sort()) {
    const result = payload.cutSets[advisoryId];
    cutSets[advisoryId] = result ? [...result.cutSets.map((s) => [...s.edges.map((e) => e.edgeId)].sort())].sort(compareStringLists) : [];
  }
  const blastRadius = {};
  for (const advisoryId of Object.keys(payload.blastRadius).sort()) {
    const radius = payload.blastRadius[advisoryId];
    const buckets = {};
    if (radius) {
      for (const bucket of RADIUS_BUCKETS) {
        buckets[bucket] = [...radius.affected[bucket]].map((m) => m.id);
      }
    }
    blastRadius[advisoryId] = buckets;
  }
  return {
    findings: payload.findings.map((f) => f.id).sort(),
    cutSets,
    blastRadius
  };
}
function signatureEqual(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}
function deriveCounterfactual(graph2, removeEdgeIds, addEdges, maxDeltaEdges = MAX_DELTA_EDGES) {
  const fail = (inputError, limitError = false) => ({ result: null, inputError, limitError });
  if (maxDeltaEdges < 1) return fail("max_delta_edges must be at least 1.");
  if (typeof removeEdgeIds === "string" || !removeEdgeIds?.[Symbol.iterator]) {
    return fail("remove_edge_ids must be a list of stored edge ids.");
  }
  if (typeof addEdges === "string" || !addEdges?.[Symbol.iterator]) {
    return fail("add_edges must be a list of edge objects.");
  }
  const removeList = Array.isArray(removeEdgeIds) ? removeEdgeIds : [...removeEdgeIds];
  const addList = Array.isArray(addEdges) ? addEdges : [...addEdges];
  const removals = removeList.slice(0, maxDeltaEdges + 1);
  const additions = addList.slice(0, Math.max(0, maxDeltaEdges + 1 - removals.length));
  if (removals.length + additions.length > maxDeltaEdges) {
    return fail(null, true);
  }
  if (removals.some((id) => typeof id !== "string" || !id)) {
    return fail("remove_edge_ids must be non-empty strings.");
  }
  const before = deriveExposureFindings(graph2);
  if (before.inputError) return fail(before.inputError);
  if (before.limitError) return fail(null, true);
  const storedIds = storedEdgeIds(graph2);
  const removalSet = new Set(removals);
  const removeIds = [...removalSet].sort();
  if ([...removalSet].some((id) => !storedIds.has(id))) {
    return fail("A removed edge is not stored in this graph.");
  }
  const nodes = /* @__PURE__ */ new Set();
  for (const n of asArray(graph2.nodes)) {
    if (n && typeof n.type === "string" && typeof n.id === "string") nodes.add(nodeKey(n.type, n.id));
  }
  const normalizedAdd = [];
  for (const edge of additions) {
    const { edge: normalized, error } = normalizeAddedEdge(edge, storedIds, nodes);
    if (error) return fail(error);
    normalizedAdd.push(normalized);
  }
  const addedIds = normalizedAdd.map((e) => e.id);
  if (new Set(addedIds).size !== addedIds.length) return fail("add_edges repeats an edge id.");
  if (addedIds.some((id) => removalSet.has(id))) return fail("The delta both removes and adds the same edge id.");
  normalizedAdd.sort((a, b) => a.id.localeCompare(b.id));
  const producers = [...new Set(normalizedAdd.map((e) => e.provenance.producer))].sort();
  const modified = {
    ...graph2,
    edges: [
      ...asArray(graph2.edges).filter((e) => !(e && typeof e.id === "string" && removalSet.has(e.id))),
      ...normalizedAdd.map((e) => ({
        id: e.id,
        type: e.type,
        source: e.source,
        target: e.target,
        status: e.status,
        freshness: e.freshness,
        provenance: e.provenance
      }))
    ]
  };
  const after = deriveExposureFindings(modified);
  if (after.inputError) return fail(after.inputError);
  if (after.limitError) return fail(null, true);
  const advisories = [.../* @__PURE__ */ new Set([
    ...before.findings.map((f) => f.advisory?.id ?? ""),
    ...after.findings.map((f) => f.advisory?.id ?? "")
  ])].filter(Boolean).sort();
  if (advisories.length > MAX_AFFECTED_ADVISORIES) {
    return fail(null, true);
  }
  const beforeCutSets = {};
  const afterCutSets = {};
  const beforeRadius = {};
  const afterRadius = {};
  for (const advisoryId of advisories) {
    const bc = deriveCutSets(graph2, { advisoryId });
    if (bc.inputError) return fail(bc.inputError);
    if (bc.limitError) return fail(null, true);
    beforeCutSets[advisoryId] = bc.result;
    const ac = deriveCutSets(modified, { advisoryId });
    if (ac.inputError) return fail(ac.inputError);
    if (ac.limitError) return fail(null, true);
    afterCutSets[advisoryId] = ac.result;
    const br = deriveBlastRadius(graph2, advisoryId);
    if (br.inputError) return fail(br.inputError);
    if (br.limitError) return fail(null, true);
    beforeRadius[advisoryId] = br.radius;
    const ar = deriveBlastRadius(modified, advisoryId);
    if (ar.inputError) return fail(ar.inputError);
    if (ar.limitError) return fail(null, true);
    afterRadius[advisoryId] = ar.radius;
  }
  const beforePayload = {
    findings: stamped(before.findings),
    cutSets: beforeCutSets,
    blastRadius: beforeRadius
  };
  const afterPayload = {
    findings: stamped(after.findings),
    cutSets: afterCutSets,
    blastRadius: afterRadius
  };
  const changed = !signatureEqual(exposureSignature(beforePayload), exposureSignature(afterPayload));
  const note = changed ? null : "The delta changes nothing: the before and after exposure are identical.";
  return {
    result: {
      schemaVersion: SUPPORTED_SCHEMA_VERSION,
      scope: "vulnerability_counterfactual",
      counterfactual: true,
      delta: { removeEdgeIds: removeIds, addEdges: normalizedAdd, producers },
      before: beforePayload,
      after: afterPayload,
      changed,
      note,
      statement: COUNTERFACTUAL_STATEMENT,
      assumptions: [...ASSUMPTIONS_ENVELOPE, COUNTERFACTUAL_ASSUMPTION],
      coverage: {
        advisories,
        findingsBefore: beforePayload.findings.length,
        findingsAfter: afterPayload.findings.length
      }
    },
    inputError: null,
    limitError: false
  };
}
function radiusSubgraph(graph2, radius) {
  const nodes = asArray(graph2.nodes);
  const edges = asArray(graph2.edges);
  const byKey = /* @__PURE__ */ new Map();
  for (const n of nodes) {
    if (typeof n?.type === "string" && typeof n?.id === "string") byKey.set(nodeKey(n.type, n.id), n);
  }
  if (!radius) return { nodes: [], edges: [] };
  const keepNodes = /* @__PURE__ */ new Set();
  keepNodes.add(nodeKey("ADVISORY", radius.advisoryId));
  for (const m of radius.affected.components) keepNodes.add(nodeKey("COMPONENT", m.id));
  for (const m of radius.affected.scans) keepNodes.add(nodeKey("SBOM_SCAN", m.id));
  for (const m of radius.affected.releases) keepNodes.add(nodeKey("RESOURCE", m.id));
  for (const m of radius.affected.workloads) keepNodes.add(nodeKey("RESOURCE", m.id));
  for (const m of radius.affected.contracts) keepNodes.add(nodeKey("CONTRACT", m.id));
  for (const m of radius.affected.analyses) keepNodes.add(nodeKey("ANALYSIS", m.id));
  const keepEdges = /* @__PURE__ */ new Set();
  for (const e of edges) {
    if (!e || typeof e.type !== "string" || !e.source || !e.target) continue;
    const sk = nodeKey(e.source.type, e.source.id);
    const tk = nodeKey(e.target.type, e.target.id);
    if (keepNodes.has(sk) && keepNodes.has(tk)) keepEdges.add(e.id);
  }
  const protectedReleases = new Set(radius.affected.contracts.flatMap((c) => c.releaseIds.map((r) => nodeKey("RESOURCE", r))));
  const dsNodes = [...keepNodes].map((k) => {
    const n = byKey.get(k);
    let tone = "neutral";
    if (n.type === "ADVISORY") {
      const sev = severityOf(n);
      tone = sev === "critical" || sev === "high" ? "bad" : sev === "medium" ? "warn" : "neutral";
    } else if (n.type === "RESOURCE") {
      tone = protectedReleases.has(k) ? "good" : "warn";
    } else if (n.type === "CONTRACT" || n.type === "ANALYSIS") {
      tone = "good";
    }
    return {
      id: n.id,
      label: safeText(n.label, n.id),
      kind: safeLabel(n.kind ?? n.type),
      tone,
      detail: n.type === "ADVISORY" ? `Severity ${severityOf(n)}${nodeAttr(n, "fixed_version") ? ` \xB7 fixed in ${nodeAttr(n, "fixed_version")}` : ""}` : n.type === "RESOURCE" && n.kind === "release_artifact" ? protectedReleases.has(k) ? "Protected by a contract in this radius" : "No protecting contract in this radius" : safeText(n.kind ?? n.type)
    };
  });
  const dsEdges = edges.filter((e) => keepEdges.has(e.id)).map((e) => ({ source: e.source.id, target: e.target.id, kind: e.type }));
  return { nodes: dsNodes, edges: dsEdges };
}
function chainSubgraph(graph2, finding) {
  const nodes = asArray(graph2.nodes);
  const edges = asArray(graph2.edges);
  const byKey = /* @__PURE__ */ new Map();
  for (const n of nodes) {
    if (typeof n?.type === "string" && typeof n?.id === "string") byKey.set(nodeKey(n.type, n.id), n);
  }
  if (!finding) return { nodes: [], edges: [] };
  const keepNodes = /* @__PURE__ */ new Set();
  if (finding.advisory) keepNodes.add(nodeKey("ADVISORY", finding.advisory.id));
  if (finding.component) keepNodes.add(nodeKey("COMPONENT", finding.component.id));
  if (finding.scan) keepNodes.add(nodeKey("SBOM_SCAN", finding.scan.id));
  if (finding.scannedResource) keepNodes.add(nodeKey("RESOURCE", finding.scannedResource.id));
  if (finding.affected) keepNodes.add(nodeKey("RESOURCE", finding.affected.id));
  if (finding.followedHop?.intermediate) keepNodes.add(nodeKey("RESOURCE", finding.followedHop.intermediate.id));
  for (const contract of finding.protectingContracts) keepNodes.add(nodeKey("CONTRACT", contract.id));
  const keepEdges = /* @__PURE__ */ new Set();
  for (const edgeId of finding.chainEdgeIds) {
    if (edgeId) keepEdges.add(edgeId);
  }
  const byId = /* @__PURE__ */ new Map();
  for (const e of edges) {
    if (e && typeof e.id === "string" && !byId.has(e.id)) byId.set(e.id, e);
  }
  for (const contract of finding.protectingContracts) {
    for (const e of edges) {
      if (e && e.type === "PROTECTS" && e.source?.type === "CONTRACT" && e.source.id === contract.id && e.target?.type === "RESOURCE" && finding.scannedResource && e.target.id === finding.scannedResource.id && e.status === "active") {
        keepEdges.add(e.id);
      }
    }
  }
  const protectedReleases = /* @__PURE__ */ new Set();
  for (const contract of finding.protectingContracts) {
    if (finding.affected) {
      for (const e of edges) {
        if (e && e.type === "PROTECTS" && e.source?.type === "CONTRACT" && e.source.id === contract.id && e.target?.type === "RESOURCE" && e.target.id === finding.affected.id && e.status === "active") {
          protectedReleases.add(nodeKey("RESOURCE", finding.affected.id));
        }
      }
    }
  }
  const dsNodes = [...keepNodes].map((k) => byKey.get(k)).filter((n) => n !== void 0).map((n) => {
    const k = nodeKey(n.type, n.id);
    let tone = "neutral";
    if (n.type === "ADVISORY") {
      const sev = severityOf(n);
      tone = sev === "critical" || sev === "high" ? "bad" : sev === "medium" ? "warn" : "neutral";
    } else if (n.type === "RESOURCE") {
      tone = protectedReleases.has(k) ? "good" : "warn";
    } else if (n.type === "CONTRACT") {
      tone = "good";
    }
    return {
      id: n.id,
      label: safeText(n.label, n.id),
      kind: safeLabel(n.kind ?? n.type),
      tone,
      detail: n.type === "ADVISORY" ? `Severity ${severityOf(n)}${nodeAttr(n, "fixed_version") ? ` \xB7 fixed in ${nodeAttr(n, "fixed_version")}` : ""}` : n.type === "RESOURCE" && n.kind === "release_artifact" ? protectedReleases.has(k) ? "Protected by a contract in this radius" : "No protecting contract in this radius" : n.type === "RESOURCE" ? "Scanned resource \u2014 the scan ran here" : safeText(n.kind ?? n.type)
    };
  });
  const dsEdges = edges.filter((e) => keepEdges.has(e.id)).map((e) => ({ source: e.source.id, target: e.target.id, kind: e.type }));
  return { nodes: dsNodes, edges: dsEdges };
}
function staleEdgeCount(graph2) {
  return asArray(graph2.edges).filter((e) => e?.freshness === "stale").length;
}
function cutSetsForFinding(result, findingId) {
  if (!result) return [];
  return result.cutSets.filter((s) => s.findingIds.includes(findingId));
}

// test-derivation.ts
var graph = JSON.parse(readFileSync("./graph-response.json", "utf8"));
var corrRef = JSON.parse(readFileSync("./correlator-response.json", "utf8"));
var cutGhsaRef = JSON.parse(readFileSync("./cut-sets-ghsa.json", "utf8"));
var cutPysecRef = JSON.parse(readFileSync("./cut-sets-pysec.json", "utf8"));
var cutUnknownRef = JSON.parse(readFileSync("./cut-sets-unknown.json", "utf8"));
var wideCutLimitRef = JSON.parse(readFileSync("./wide-cutsets-limit-ref.json", "utf8"));
var ghsaRef = JSON.parse(readFileSync("./blast-radius-ghsa.json", "utf8"));
var pysecRef = JSON.parse(readFileSync("./blast-radius-pysec.json", "utf8"));
var unknownRef = JSON.parse(readFileSync("./blast-radius-unknown.json", "utf8"));
var cfRemoveE1Ref = JSON.parse(readFileSync("./counterfactual-remove-e1.json", "utf8"));
var cfAddContractRef = JSON.parse(readFileSync("./counterfactual-add-contract.json", "utf8"));
var cfNochangeRef = JSON.parse(readFileSync("./counterfactual-nochange.json", "utf8"));
var verifyE1Ref = JSON.parse(readFileSync("./verify-cut-e1.json", "utf8"));
var verifyE1E2Ref = JSON.parse(readFileSync("./verify-cut-e1e2.json", "utf8"));
var verifyE6Ref = JSON.parse(readFileSync("./verify-cut-e6.json", "utf8"));
var verifyE999Ref = JSON.parse(readFileSync("./verify-cut-e999.json", "utf8"));
var passed = 0;
var failed = 0;
function assert(cond, msg) {
  if (!cond) {
    console.error("FAIL:", msg);
    failed += 1;
  } else {
    passed += 1;
    console.log("ok:", msg);
  }
}
function eq(actual, expected, msg) {
  assert(JSON.stringify(actual) === JSON.stringify(expected), `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function mirrorFindingId(refFinding) {
  return [
    refFinding.vulnerability.advisory_id,
    refFinding.vulnerability.component.id,
    refFinding.evidence.scan_id,
    refFinding.affected_resource.id
  ].join("|");
}
function translateFindingIds(ids, refFindings) {
  const byId = new Map(refFindings.map((f) => [f.id, f]));
  return ids.map((id) => {
    const ref = byId.get(id);
    return ref ? mirrorFindingId(ref) : id;
  }).sort();
}
var correlation = deriveExposureFindings(graph);
assert(correlation.inputError === null, `no input error (got ${correlation.inputError})`);
assert(correlation.limitError === false, "no limit error");
assert(correlation.findings.length === 2, `2 findings (got ${correlation.findings.length})`);
assert(correlation.coverage.releaseFindings === 2, `2 release findings (got ${correlation.coverage.releaseFindings})`);
assert(correlation.coverage.instanceFindings === 0, `0 instance findings (got ${correlation.coverage.instanceFindings})`);
assert(correlation.coverage.findingsViaFollowedHop === 2, `2 findings via followed hop (got ${correlation.coverage.findingsViaFollowedHop})`);
eq(correlation.coverage.ambiguousAttributions, corrRef.coverage.ambiguous_attributions, "ambiguous attributions matches correlator");
eq(correlation.coverage.duplicatePathsMerged, corrRef.coverage.duplicate_paths_merged, "duplicate paths merged matches correlator");
eq(correlation.coverage.excludedChainLinks, corrRef.coverage.excluded_chain_links, "excluded chain links matches correlator");
eq(correlation.coverage.unresolvedChainLinks, corrRef.coverage.unresolved_chain_links, "unresolved chain links matches correlator");
eq(correlation.coverage.scannedWithoutRelease, corrRef.coverage.scanned_resources_without_release, "scanned without release matches correlator");
var ghsaFinding = correlation.findings.find((f) => f.advisory?.id === "GHSA-8q59-q68h-6hv4");
var pysecFinding = correlation.findings.find((f) => f.advisory?.id === "PYSEC-2023-74");
var ghsaRefFinding = corrRef.findings.find((f) => f.vulnerability.advisory_id === "GHSA-8q59-q68h-6hv4");
var pysecRefFinding = corrRef.findings.find((f) => f.vulnerability.advisory_id === "PYSEC-2023-74");
assert(!!ghsaFinding && !!pysecFinding, "both findings present");
assert(ghsaFinding.level === "release" && ghsaFinding.affected?.id === "local://release_artifact/release-artifact-1", "GHSA finding is release-level on release-artifact-1");
assert(ghsaFinding.followedHop?.edgeId === "e1", `GHSA followed hop e1 (got ${ghsaFinding.followedHop?.edgeId})`);
assert(ghsaFinding.followedHop?.intermediate?.id === "local://ec2_instance/i-web", "GHSA followed hop intermediate is i-web");
assert(ghsaFinding.freshness === "fresh", `GHSA freshness fresh (got ${ghsaFinding.freshness})`);
assert(pysecFinding.freshness === "stale", `PYSEC freshness stale (got ${pysecFinding.freshness})`);
assert(pysecFinding.edgeFreshness.affects === "stale", "PYSEC affects edge is stale");
eq(ghsaFinding.chainEdgeIds, ghsaRefFinding.evidence.edge_ids, "GHSA chain edge ids match correlator");
eq(pysecFinding.chainEdgeIds, pysecRefFinding.evidence.edge_ids, "PYSEC chain edge ids match correlator");
assert(ghsaFinding.statement === ghsaRefFinding.statement, "GHSA statement matches correlator (level-aware release wording)");
assert(pysecFinding.statement === pysecRefFinding.statement, "PYSEC statement matches correlator");
eq(ghsaFinding.assumptions, ghsaRefFinding.assumptions, "GHSA assumptions match correlator");
eq(ghsaFinding.releaseAttribution.status, ghsaRefFinding.release_attribution.status, "GHSA attribution status matches correlator");
eq(ghsaFinding.releaseAttribution.releases, ghsaRefFinding.release_attribution.releases, "GHSA attribution releases match correlator");
eq(ghsaFinding.edgeFreshness, ghsaRefFinding.edge_freshness, "GHSA per-edge freshness matches correlator");
eq(ghsaFinding.provenance, ghsaRefFinding.provenance, "GHSA per-edge provenance matches correlator");
assert(ghsaFinding.unknownLegs.some((u) => u.missing_link === "release -> workload"), "GHSA unknown leg release -> workload present");
assert(ghsaFinding.protectingContracts.length === 1 && ghsaFinding.protectingContracts[0].id === "contract-1", "GHSA protecting contract is contract-1 \u2014 it protects i-web, the SCANNED resource (deployment context, as the Exposure page shows it); it does NOT protect the release, so it is NOT in the radius");
var ghsaCuts = deriveCutSets(graph, { advisoryId: "GHSA-8q59-q68h-6hv4" });
assert(ghsaCuts.inputError === null, `GHSA cut sets no input error (got ${ghsaCuts.inputError})`);
assert(ghsaCuts.limitError === false, "GHSA cut sets no limit error");
assert(ghsaCuts.result !== null, "GHSA cut sets result exists");
var gcr = ghsaCuts.result;
eq(gcr.schemaVersion, cutGhsaRef.schema_version, "GHSA cut sets schema version matches cut_sets");
eq(gcr.scope, cutGhsaRef.scope, "GHSA cut sets scope matches cut_sets");
eq(gcr.target.advisoryId, cutGhsaRef.target.advisory_id, "GHSA cut sets target advisory matches cut_sets");
eq(gcr.target.findingIds, translateFindingIds(cutGhsaRef.target.finding_ids, corrRef.findings), "GHSA cut sets target finding ids match cut_sets (translated from the sha256 ids)");
eq(gcr.evaluations, cutGhsaRef.evaluations, "GHSA cut sets evaluations matches cut_sets (5)");
eq(gcr.statement, cutGhsaRef.statement, "GHSA cut sets statement matches cut_sets");
assert(gcr.statement === CUT_SET_STATEMENT, "GHSA cut sets statement is the not-a-recommendation clause");
eq(gcr.attributionNote, cutGhsaRef.attribution_note, "GHSA cut sets attribution note matches cut_sets");
eq(gcr.note, cutGhsaRef.note, "GHSA cut sets note matches cut_sets");
eq(gcr.uncuttableChainEdges, cutGhsaRef.uncuttable_chain_edges, "GHSA uncuttable chain edges match cut_sets");
assert(gcr.cutSets.length === cutGhsaRef.cut_sets.length, `GHSA ${gcr.cutSets.length} cut sets matches cut_sets (${cutGhsaRef.cut_sets.length})`);
for (const refSet of cutGhsaRef.cut_sets) {
  const refEdges = refSet.edges.map((e) => e.edge_id);
  const mine = gcr.cutSets.find((s) => JSON.stringify(s.edges.map((e) => e.edgeId)) === JSON.stringify(refEdges));
  assert(!!mine, `GHSA cut set {${refEdges.join(", ")}} present`);
  if (mine) {
    eq(mine.findingIds, translateFindingIds(refSet.finding_ids, corrRef.findings), `GHSA cut set {${refEdges.join(", ")}} finding ids match cut_sets (translated from the sha256 ids)`);
    eq(mine.targetFindingIds, translateFindingIds(refSet.target_finding_ids, corrRef.findings), `GHSA cut set {${refEdges.join(", ")}} target finding ids match cut_sets (translated)`);
    eq(mine.meaning, refSet.meaning, `GHSA cut set {${refEdges.join(", ")}} meaning matches cut_sets`);
    eq(mine.attributionNote, refSet.attribution_note, `GHSA cut set {${refEdges.join(", ")}} attribution note matches cut_sets`);
    eq(mine.verified.eliminates, refSet.verified.eliminates, `GHSA cut set {${refEdges.join(", ")}} verified.eliminates matches cut_sets`);
    eq(mine.verified.minimal, refSet.verified.minimal, `GHSA cut set {${refEdges.join(", ")}} verified.minimal matches cut_sets`);
    eq(mine.verified.byRerun, refSet.verified.by_rerun, `GHSA cut set {${refEdges.join(", ")}} verified.by_rerun matches cut_sets`);
    for (const refEdge of refSet.edges) {
      const myEdge = mine.edges.find((e) => e.edgeId === refEdge.edge_id);
      assert(!!myEdge, `GHSA cut set edge ${refEdge.edge_id} present`);
      if (myEdge) {
        eq(myEdge.relType, refEdge.rel_type, `GHSA cut set edge ${refEdge.edge_id} rel_type matches`);
        eq(myEdge.role, refEdge.role, `GHSA cut set edge ${refEdge.edge_id} role matches`);
        eq(myEdge.evidenceId, refEdge.evidence_id, `GHSA cut set edge ${refEdge.edge_id} evidence_id matches`);
      }
    }
    for (const refFinding of refSet.findings) {
      const mirrorId = translateFindingIds([refFinding.id], corrRef.findings)[0];
      const myFinding = mine.findings.find((f) => f.id === mirrorId);
      assert(!!myFinding, `GHSA cut set eliminated finding ${mirrorId} present`);
      if (myFinding) {
        eq(myFinding.level, refFinding.level, "GHSA cut set eliminated finding level matches");
        eq(myFinding.advisoryId, refFinding.advisory_id, "GHSA cut set eliminated finding advisory matches");
        eq(myFinding.releaseAttributionStatus, refFinding.release_attribution_status, "GHSA cut set eliminated finding attribution matches");
        eq(myFinding.affectedResource?.id, refFinding.affected_resource.id, "GHSA cut set eliminated finding affected resource matches");
      }
    }
  }
}
assert(gcr.cutSets.every((s) => s.edges.length === 1), "GHSA all cut sets are size 1");
var e2Set = gcr.cutSets.find((s) => s.edges.map((e) => e.edgeId).join(",") === "e2");
assert(e2Set?.findingIds.length === 1, "GHSA {e2} eliminates exactly its target (GHSA-specific edge, no collateral)");
for (const shared of ["e1", "e4", "e5"]) {
  const set = gcr.cutSets.find((s) => s.edges.map((e) => e.edgeId).join(",") === shared);
  assert(set?.findingIds.length === 2, `GHSA {${shared}} eliminates BOTH findings (shared edge \u2014 collateral, stated)`);
}
assert(gcr.cutSets.every((s) => s.verified.eliminates && s.verified.minimal && s.verified.byRerun), "GHSA every cut set is verified (eliminates, minimal, by_rerun all true)");
var pysecCuts = deriveCutSets(graph, { advisoryId: "PYSEC-2023-74" });
assert(pysecCuts.result !== null, "PYSEC cut sets result exists");
var pcr = pysecCuts.result;
eq(pcr.evaluations, cutPysecRef.evaluations, "PYSEC cut sets evaluations matches cut_sets (5)");
assert(pcr.cutSets.length === 4, `PYSEC 4 cut sets (got ${pcr.cutSets.length})`);
eq(pcr.cutSets.map((s) => s.edges.map((e) => e.edgeId)), cutPysecRef.cut_sets.map((s) => s.edges.map((e) => e.edge_id)), "PYSEC cut sets match cut_sets");
assert(pcr.cutSets.some((s) => s.edges.map((e) => e.edgeId).join(",") === "e3"), "PYSEC cut sets include {e3} (the stale AFFECTS edge)");
var unknownCuts = deriveCutSets(graph, { advisoryId: "CVE-2021-99999" });
assert(unknownCuts.result !== null, "unknown advisory cut sets result exists (not null)");
var ucr = unknownCuts.result;
eq(ucr.cutSets, [], "unknown advisory 0 cut sets");
eq(ucr.note, cutUnknownRef.note, "unknown advisory note matches cut_sets");
eq(ucr.evaluations, 0, "unknown advisory 0 evaluations");
var vE1 = verifyCutSet(graph, [ghsaFinding.id], ["e1"]);
assert(vE1.inputError === null, `verify {e1} no input error (got ${vE1.inputError})`);
eq(vE1.result?.eliminates, verifyE1Ref.eliminates, "verify {e1} eliminates matches");
eq(vE1.result?.minimal, verifyE1Ref.minimal, "verify {e1} minimal matches");
eq(vE1.result?.eliminatedFindingIds, translateFindingIds(verifyE1Ref.eliminated_finding_ids, corrRef.findings), "verify {e1} eliminated finding ids match (translated)");
eq(vE1.result?.survivingFindingIds, translateFindingIds(verifyE1Ref.surviving_finding_ids, corrRef.findings), "verify {e1} surviving finding ids match (translated)");
eq(vE1.result?.properSubsetsChecked, verifyE1Ref.proper_subsets_checked, "verify {e1} proper subsets checked matches (1)");
eq(vE1.result?.nonMinimalWitness, verifyE1Ref.non_minimal_witness, "verify {e1} non-minimal witness matches (null)");
eq(vE1.result?.evaluations, verifyE1Ref.evaluations, "verify {e1} evaluations matches (2)");
var vE1E2 = verifyCutSet(graph, [ghsaFinding.id], ["e1", "e2"]);
eq(vE1E2.result?.eliminates, verifyE1E2Ref.eliminates, "verify {e1, e2} eliminates matches");
eq(vE1E2.result?.minimal, verifyE1E2Ref.minimal, "verify {e1, e2} minimal is false (not minimal)");
eq(vE1E2.result?.eliminatedFindingIds, translateFindingIds(verifyE1E2Ref.eliminated_finding_ids, corrRef.findings), "verify {e1, e2} eliminated finding ids match (translated)");
eq(vE1E2.result?.survivingFindingIds, translateFindingIds(verifyE1E2Ref.surviving_finding_ids, corrRef.findings), "verify {e1, e2} surviving finding ids match (translated)");
eq(vE1E2.result?.properSubsetsChecked, verifyE1E2Ref.proper_subsets_checked, "verify {e1, e2} proper subsets checked matches (3)");
eq(vE1E2.result?.nonMinimalWitness, verifyE1E2Ref.non_minimal_witness, "verify {e1, e2} non-minimal witness matches ([e1])");
eq(vE1E2.result?.evaluations, verifyE1E2Ref.evaluations, "verify {e1, e2} evaluations matches (3)");
var vE6 = verifyCutSet(graph, [ghsaFinding.id], ["e6"]);
eq(vE6.result?.eliminates, verifyE6Ref.eliminates, "verify {e6} eliminates is false");
eq(vE6.result?.minimal, verifyE6Ref.minimal, "verify {e6} minimal is false");
eq(vE6.result?.eliminatedFindingIds, translateFindingIds(verifyE6Ref.eliminated_finding_ids, corrRef.findings), "verify {e6} eliminated finding ids match (translated, empty)");
eq(vE6.result?.survivingFindingIds, translateFindingIds(verifyE6Ref.surviving_finding_ids, corrRef.findings), "verify {e6} surviving finding ids match (translated, the GHSA finding)");
eq(vE6.result?.properSubsetsChecked, verifyE6Ref.proper_subsets_checked, "verify {e6} proper subsets checked matches (1)");
eq(vE6.result?.nonMinimalWitness, verifyE6Ref.non_minimal_witness, "verify {e6} non-minimal witness matches (null)");
eq(vE6.result?.evaluations, verifyE6Ref.evaluations, "verify {e6} evaluations matches (2)");
var vE999 = verifyCutSet(graph, [ghsaFinding.id], ["e999"]);
assert(vE999.result === null && vE999.inputError === verifyE999Ref.message, `verify {e999} rejects a non-stored edge with the module's message (got ${vE999.inputError})`);
var vNoTarget = verifyCutSet(graph, [], ["e1"]);
assert(vNoTarget.result === null && vNoTarget.inputError !== null, "verify with no target finding is an input error");
var vNoEdge = verifyCutSet(graph, [ghsaFinding.id], []);
assert(vNoEdge.result === null && vNoEdge.inputError !== null, "verify with no edge is an input error");
var ghsa = deriveBlastRadius(graph, "GHSA-8q59-q68h-6hv4");
assert(ghsa.inputError === null, `GHSA radius no input error (got ${ghsa.inputError})`);
assert(ghsa.limitError === false, "GHSA radius no limit error");
assert(ghsa.radius !== null, "GHSA radius exists");
var gr = ghsa.radius;
eq(gr.schemaVersion, ghsaRef.schema_version, "GHSA radius schema version matches blast_radius");
eq(gr.scope, ghsaRef.scope, "GHSA radius scope matches blast_radius");
eq(gr.advisoryId, ghsaRef.advisory_id, "GHSA radius advisory id matches");
eq(gr.advisoryFreshness, ghsaRef.advisory_freshness, "GHSA radius advisory freshness matches blast_radius");
eq(gr.coverage.findings, ghsaRef.coverage.findings, "GHSA radius findings matches blast_radius");
eq(gr.coverage.excludedNonActiveEdges, ghsaRef.coverage.excluded_non_active_edges, "GHSA radius excluded non-active matches blast_radius");
eq(gr.coverage.unresolvedLinks, ghsaRef.coverage.unresolved_links, "GHSA radius unresolved matches blast_radius");
for (const bucket of ["components", "scans", "releases", "workloads", "contracts", "analyses"]) {
  eq(gr.coverage.members[bucket], ghsaRef.coverage.members[bucket], `GHSA radius ${bucket} count matches blast_radius`);
  const mine = gr.affected[bucket];
  const ref = ghsaRef.affected[bucket];
  eq(mine.length, ref.length, `GHSA radius ${bucket} list length matches blast_radius`);
  for (const rm of ref) {
    const mm = mine.find((m) => m.id === rm.id);
    assert(!!mm, `GHSA radius ${bucket} member ${rm.id} present`);
    if (mm) {
      eq(mm.evidenceEdgeIds, rm.evidence_edge_ids, `GHSA radius ${bucket} ${rm.id} evidence matches blast_radius`);
      eq(mm.freshness, rm.freshness, `GHSA radius ${bucket} ${rm.id} freshness matches blast_radius`);
    }
  }
}
assert(gr.affected.contracts.length === 0, "GHSA radius 0 contracts \u2014 contract-1 protects i-web, NOT the release");
assert(gr.affected.analyses.length === 0, "GHSA radius 0 analyses");
eq(gr.unknown.map((u) => u.missing_link), ghsaRef.unknown.map((u) => u.missing_link), "GHSA radius unknown legs match blast_radius");
eq(gr.unknown[0].reason, ghsaRef.unknown[0].reason, "GHSA radius unknown reason matches blast_radius wording");
eq(gr.unknown[0].would_need, ghsaRef.unknown[0].would_need, "GHSA radius unknown would_need matches blast_radius wording");
eq(gr.statement, ghsaRef.statement, "GHSA radius statement matches blast_radius");
assert(gr.note === null, "GHSA radius note is null (findings exist)");
var pysec = deriveBlastRadius(graph, "PYSEC-2023-74");
assert(pysec.radius !== null, "PYSEC radius exists");
var pr = pysec.radius;
eq(pr.advisoryFreshness, pysecRef.advisory_freshness, "PYSEC radius advisory freshness matches blast_radius");
eq(pr.affected.components[0]?.freshness, "stale", "PYSEC radius component labelled stale");
eq(pr.affected.releases[0]?.freshness, "stale", "PYSEC radius release labelled stale");
eq(pr.affected.scans[0]?.freshness, "fresh", "PYSEC radius scan stays fresh");
eq(pr.affected.workloads[0]?.freshness, "fresh", "PYSEC radius workload stays fresh");
for (const bucket of ["components", "scans", "releases", "workloads", "contracts", "analyses"]) {
  eq(pr.coverage.members[bucket], pysecRef.coverage.members[bucket], `PYSEC radius ${bucket} count matches blast_radius`);
}
var unknown = deriveBlastRadius(graph, "CVE-2021-99999");
assert(unknown.radius !== null, "unknown advisory radius exists (empty, with a note)");
var ur = unknown.radius;
eq(ur.coverage.findings, 0, "unknown advisory radius 0 findings");
eq(ur.note, unknownRef.note, "unknown advisory radius note matches blast_radius");
eq(ur.unknown.length, 3, "unknown advisory radius 3 unknown legs");
eq(ur.statement, unknownRef.statement, "unknown advisory radius statement is the release wording (the empty default)");
var cfRemoveE1 = deriveCounterfactual(graph, ["e1"], []);
assert(cfRemoveE1.inputError === null, `counterfactual remove e1 no input error (got ${cfRemoveE1.inputError})`);
assert(cfRemoveE1.limitError === false, "counterfactual remove e1 no limit error");
assert(cfRemoveE1.result !== null, "counterfactual remove e1 result exists");
var cfr = cfRemoveE1.result;
eq(cfr.schemaVersion, cfRemoveE1Ref.schema_version, "counterfactual remove e1 schema version matches the Mac module");
eq(cfr.scope, cfRemoveE1Ref.scope, "counterfactual remove e1 scope matches the Mac module");
assert(cfr.counterfactual === true, "counterfactual remove e1 is stamped counterfactual: true");
eq(cfr.delta.removeEdgeIds, cfRemoveE1Ref.delta.remove_edge_ids, "counterfactual remove e1 delta removals match the Mac module");
eq(cfr.delta.addEdges, cfRemoveE1Ref.delta.add_edges, "counterfactual remove e1 delta additions match the Mac module");
eq(cfr.delta.producers, cfRemoveE1Ref.delta.producers, "counterfactual remove e1 delta producers match the Mac module");
eq(cfr.changed, cfRemoveE1Ref.changed, "counterfactual remove e1 changed matches the Mac module (true)");
eq(cfr.note, cfRemoveE1Ref.note, "counterfactual remove e1 note matches the Mac module (null)");
eq(cfr.statement, cfRemoveE1Ref.statement, "counterfactual remove e1 statement matches the Mac module (the plain modeled statement)");
eq(cfr.assumptions, cfRemoveE1Ref.assumptions, "counterfactual remove e1 assumptions match the Mac module (envelope + counterfactual assumption)");
eq(cfr.coverage.advisories, cfRemoveE1Ref.coverage.advisories, "counterfactual remove e1 coverage advisories match the Mac module");
eq(cfr.coverage.findingsBefore, cfRemoveE1Ref.coverage.findings_before, "counterfactual remove e1 findings before matches");
eq(cfr.coverage.findingsAfter, cfRemoveE1Ref.coverage.findings_after, "counterfactual remove e1 findings after matches");
eq(cfr.before.findings.map((f) => f.id).sort(), translateFindingIds(cfRemoveE1Ref.before.findings.map((f) => f.id), cfRemoveE1Ref.before.findings), "counterfactual remove e1 before finding ids match (translated)");
eq(cfr.after.findings.map((f) => f.id).sort(), translateFindingIds(cfRemoveE1Ref.after.findings.map((f) => f.id), cfRemoveE1Ref.after.findings), "counterfactual remove e1 after finding ids match (translated through the after findings \u2014 their sha256 ids differ from the before findings, instance level on i-web)");
assert(cfr.before.findings.every((f) => f.counterfactual === true), "counterfactual remove e1 before findings are stamped counterfactual: true");
assert(cfr.after.findings.every((f) => f.counterfactual === true), "counterfactual remove e1 after findings are stamped counterfactual: true");
assert(cfr.after.findings.every((f) => f.level === "instance"), "counterfactual remove e1: after findings are all instance level (cutting the hop removes the release finding, the exposure stands at instance level)");
assert(cfr.after.findings.every((f) => f.releaseAttribution.status === "unknown"), "counterfactual remove e1: after findings have UNKNOWN release attribution");
eq(Object.keys(cfr.before.cutSets).sort(), Object.keys(cfRemoveE1Ref.before.cut_sets).sort(), "counterfactual remove e1 before cut-set advisories match");
eq(Object.keys(cfr.after.cutSets).sort(), Object.keys(cfRemoveE1Ref.after.cut_sets).sort(), "counterfactual remove e1 after cut-set advisories match");
for (const advisoryId of Object.keys(cfRemoveE1Ref.after.cut_sets)) {
  const mySets = cfr.after.cutSets[advisoryId]?.cutSets.map((s) => s.edges.map((e) => e.edgeId).sort()) ?? [];
  const refSets = cfRemoveE1Ref.after.cut_sets[advisoryId].cut_sets.map((s) => s.edges.map((e) => e.edge_id).sort());
  eq(mySets, refSets, `counterfactual remove e1 after cut sets for ${advisoryId} match the Mac module`);
  eq(cfr.after.cutSets[advisoryId]?.evaluations, cfRemoveE1Ref.after.cut_sets[advisoryId].evaluations, `counterfactual remove e1 after cut-set evaluations for ${advisoryId} match`);
}
for (const advisoryId of Object.keys(cfRemoveE1Ref.after.blast_radius)) {
  const myRadius = cfr.after.blastRadius[advisoryId];
  const refRadius = cfRemoveE1Ref.after.blast_radius[advisoryId];
  assert(!!myRadius, `counterfactual remove e1 after radius for ${advisoryId} exists`);
  if (myRadius) {
    for (const bucket of ["components", "scans", "releases", "workloads", "contracts", "analyses"]) {
      eq(myRadius.affected[bucket].map((m) => m.id).sort(), refRadius.affected[bucket].map((m) => m.id).sort(), `counterfactual remove e1 after radius ${advisoryId} ${bucket} matches`);
    }
  }
}
var cfAddContract = deriveCounterfactual(graph, [], [{
  id: "hyp-1",
  type: "PROTECTS",
  source: { type: "CONTRACT", id: "contract-1" },
  target: { type: "RESOURCE", id: "local://release_artifact/release-artifact-1" },
  provenance: { classification: "assumption", producer: "hypothetical-control" }
}]);
assert(cfAddContract.inputError === null, `counterfactual add contract no input error (got ${cfAddContract.inputError})`);
assert(cfAddContract.result !== null, "counterfactual add contract result exists");
var cfa = cfAddContract.result;
eq(cfa.changed, cfAddContractRef.changed, "counterfactual add contract changed matches the Mac module (true)");
eq(cfa.delta.producers, cfAddContractRef.delta.producers, "counterfactual add contract producers match the Mac module");
eq(cfa.delta.addEdges[0]?.provenance.evidence_id, "hypothetical", 'counterfactual add contract normalized edge evidence_id is always "hypothetical" (the Mac module drops the input evidence_id)');
eq(cfa.after.blastRadius["GHSA-8q59-q68h-6hv4"]?.affected.contracts.map((c) => c.id), ["contract-1"], "counterfactual add contract: the release gains contract-1 in the radius");
eq(cfa.after.blastRadius["GHSA-8q59-q68h-6hv4"]?.affected.contracts[0]?.evidenceEdgeIds, ["hyp-1"], "counterfactual add contract: the contract cites the hypothetical edge hyp-1");
var cfNochange = deriveCounterfactual(graph, ["e6"], []);
assert(cfNochange.result !== null, "counterfactual remove e6 result exists");
var cfn = cfNochange.result;
eq(cfn.changed, cfNochangeRef.changed, "counterfactual remove e6 changed is false (a non-chain edge changes nothing)");
eq(cfn.note, cfNochangeRef.note, "counterfactual remove e6 note matches the Mac module");
function cfErrorCase(name, remove, add, refFile) {
  const ref = JSON.parse(readFileSync(refFile, "utf8"));
  const mine = deriveCounterfactual(graph, remove, add);
  assert(mine.result === null, `${name}: no result (the delta is rejected)`);
  if (ref.error_type === "CounterfactualLimitError") {
    assert(mine.limitError === true, `${name}: limitError is true (the Mac module raises CounterfactualLimitError: ${ref.message})`);
    assert(mine.inputError === null, `${name}: no input error for a limit error`);
  } else {
    assert(mine.limitError === false, `${name}: not a limit error`);
    eq(mine.inputError, ref.message, `${name}: input error message matches the Mac module`);
  }
}
cfErrorCase("cf unknown removal", ["e999"], [], "./cf-err-unknown-removal.json");
cfErrorCase("cf unsupported triple", [], [{
  id: "hyp-9",
  type: "PROTECTS",
  source: { type: "ADVISORY", id: "GHSA-8q59-q68h-6hv4" },
  target: { type: "RESOURCE", id: "local://release_artifact/release-artifact-1" },
  provenance: { classification: "assumption", producer: "hypothetical-control" }
}], "./cf-err-unsupported-triple.json");
cfErrorCase("cf missing producer", [], [{
  id: "hyp-9",
  type: "PROTECTS",
  source: { type: "CONTRACT", id: "contract-1" },
  target: { type: "RESOURCE", id: "local://release_artifact/release-artifact-1" },
  provenance: { classification: "assumption" }
}], "./cf-err-missing-producer.json");
cfErrorCase("cf shadow stored", [], [{
  id: "e1",
  type: "CONTAINS",
  source: { type: "RESOURCE", id: "local://ec2_instance/i-web" },
  target: { type: "RESOURCE", id: "local://release_artifact/release-artifact-1" },
  provenance: { classification: "assumption", producer: "hypothetical-control" }
}], "./cf-err-shadow-stored.json");
cfErrorCase("cf duplicate added", [], [
  { id: "hyp-9", type: "PROTECTS", source: { type: "CONTRACT", id: "contract-1" }, target: { type: "RESOURCE", id: "local://release_artifact/release-artifact-1" }, provenance: { classification: "assumption", producer: "hypothetical-control" } },
  { id: "hyp-9", type: "PROTECTS", source: { type: "CONTRACT", id: "contract-1" }, target: { type: "RESOURCE", id: "local://release_artifact/release-artifact-1" }, provenance: { classification: "assumption", producer: "hypothetical-control" } }
], "./cf-err-duplicate-added.json");
cfErrorCase("cf remove and add same id", ["e1"], [{
  id: "e1",
  type: "CONTAINS",
  source: { type: "RESOURCE", id: "local://ec2_instance/i-web" },
  target: { type: "RESOURCE", id: "local://release_artifact/release-artifact-1" },
  provenance: { classification: "assumption", producer: "hypothetical-control" }
}], "./cf-err-remove-and-add.json");
cfErrorCase("cf delta cap", Array(501).fill("e1"), [], "./cf-err-delta-cap.json");
var gMany = JSON.parse(readFileSync("./synthetic-many-advisories.json", "utf8"));
var cfMany = deriveCounterfactual(gMany, [], []);
var cfManyRef = JSON.parse(readFileSync("./cf-err-advisory-cap.json", "utf8"));
assert(cfMany.result === null && cfMany.limitError === true, `cf advisory cap: limitError is true (the Mac module raises CounterfactualLimitError: ${cfManyRef.message})`);
var cutRows = cutSetAdvisoryRows(graph);
assert(cutRows.length === 2, `2 cut-set advisory rows (got ${cutRows.length})`);
var ghsaCutRow = cutRows.find((r) => r.advisory.id === "GHSA-8q59-q68h-6hv4");
var pysecCutRow = cutRows.find((r) => r.advisory.id === "PYSEC-2023-74");
assert(!!ghsaCutRow && !!pysecCutRow, "both cut-set advisory rows present");
if (ghsaCutRow) {
  eq(ghsaCutRow.severity, "high", "GHSA cut-set row severity high");
  eq(ghsaCutRow.fixedVersion, "5.4", "GHSA cut-set row fixed 5.4");
  eq(ghsaCutRow.findingCount, 1, "GHSA cut-set row 1 finding");
  eq(ghsaCutRow.setCount, 4, "GHSA cut-set row 4 cut sets");
  eq(ghsaCutRow.evaluations, 5, "GHSA cut-set row 5 evaluations");
}
if (pysecCutRow) {
  eq(pysecCutRow.setCount, 4, "PYSEC cut-set row 4 cut sets");
  eq(pysecCutRow.evaluations, 5, "PYSEC cut-set row 5 evaluations");
}
var radiusRows = radiusAdvisoryRows(graph);
assert(radiusRows.length === 2, `2 radius advisory rows (got ${radiusRows.length})`);
var ghsaRadiusRow = radiusRows.find((r) => r.advisory.id === "GHSA-8q59-q68h-6hv4");
assert(!!ghsaRadiusRow, "GHSA radius row present");
if (ghsaRadiusRow) {
  eq(ghsaRadiusRow.memberCount, 4, "GHSA radius row 4 members");
  eq(ghsaRadiusRow.releaseCount, 1, "GHSA radius row 1 release");
  eq(ghsaRadiusRow.workloadCount, 1, "GHSA radius row 1 workload");
  eq(ghsaRadiusRow.contractCount, 0, "GHSA radius row 0 contracts");
  eq(ghsaRadiusRow.analysisCount, 0, "GHSA radius row 0 analyses");
  eq(ghsaRadiusRow.freshness, "fresh", "GHSA radius row freshness fresh");
  eq(ghsaRadiusRow.unknownCount, 1, "GHSA radius row 1 unknown leg");
}
var ghsaFindingCuts = cutSetsForFinding(ghsaCutRow?.result ?? null, ghsaFinding.id);
eq(ghsaFindingCuts.length, 4, "GHSA finding has 4 cut sets (the per-finding filter over the advisory enumeration)");
assert(ghsaFindingCuts.every((s) => s.findingIds.includes(ghsaFinding.id)), "every GHSA finding cut set eliminates the GHSA finding");
var chainSub = chainSubgraph(graph, ghsaFinding);
assert(chainSub.nodes.length === 6, `GHSA chain subgraph 6 nodes \u2014 5 chain nodes + contract-1 as deployment context (got ${chainSub.nodes.length}: ${chainSub.nodes.map((n) => n.id).join(", ")})`);
assert(chainSub.edges.length === 5, `GHSA chain subgraph 5 edges (got ${chainSub.edges.length})`);
assert(chainSub.nodes.some((n) => n.id === "local://release_artifact/release-artifact-1"), "release artifact IS in the chain subgraph (the affected release)");
assert(chainSub.nodes.some((n) => n.id === "local://ec2_instance/i-web"), "i-web IS in the chain subgraph (the scanned resource + followed hop intermediate)");
assert(chainSub.nodes.some((n) => n.id === "contract-1"), "contract-1 IS in the chain subgraph (deployment context: it protects the scanned resource)");
assert(!chainSub.nodes.some((n) => n.id.startsWith("arn:aws")), "principal NOT in the chain subgraph");
var chainReleaseNode = chainSub.nodes.find((n) => n.id === "local://release_artifact/release-artifact-1");
assert(chainReleaseNode?.tone === "warn", `chain release tone warn (no protecting contract on the release) (got ${chainReleaseNode?.tone})`);
var chainIwebNode = chainSub.nodes.find((n) => n.id === "local://ec2_instance/i-web");
assert(chainIwebNode?.tone === "warn", `chain i-web tone warn (exposed scanned resource) (got ${chainIwebNode?.tone})`);
var chainGhsaNode = chainSub.nodes.find((n) => n.id === "GHSA-8q59-q68h-6hv4");
assert(chainGhsaNode?.tone === "bad", `chain GHSA node tone bad (high) (got ${chainGhsaNode?.tone})`);
var radiusSub = radiusSubgraph(graph, gr);
assert(radiusSub.nodes.length === 5, `GHSA radius subgraph 5 nodes (got ${radiusSub.nodes.length})`);
assert(radiusSub.edges.length === 4, `GHSA radius subgraph 4 edges (got ${radiusSub.edges.length})`);
assert(!radiusSub.nodes.some((n) => n.id === "contract-1"), "contract-1 is NOT in the radius subgraph (it protects i-web, not the release)");
assert(staleEdgeCount(graph) === 1, `staleEdgeCount 1 (got ${staleEdgeCount(graph)})`);
var emptyCorr = deriveExposureFindings({ ...graph, nodes: [], edges: [] });
assert(emptyCorr.findings.length === 0 && emptyCorr.inputError === null, "empty graph yields 0 findings, no input error");
var malformedCorr = deriveExposureFindings({ nodes: null, edges: null });
assert(malformedCorr.findings.length === 0 && malformedCorr.inputError !== null, "malformed graph yields no findings and an input error (no throw)");
var wrongSchemaCorr = deriveExposureFindings({ ...graph, schema_version: 5 });
assert(wrongSchemaCorr.findings.length === 0 && wrongSchemaCorr.inputError !== null && wrongSchemaCorr.inputError.includes("schema"), "wrong schema version yields no findings and a schema input error");
var emptyCuts = deriveCutSets({ ...graph, nodes: [], edges: [] }, { advisoryId: "GHSA-8q59-q68h-6hv4" });
assert(emptyCuts.result !== null && emptyCuts.result.cutSets.length === 0, "empty graph cut sets: no sets, with the no-findings note");
assert(emptyCuts.result?.note === "No findings for this target; nothing to cut.", "empty graph cut sets note matches the module");
var badTarget = deriveCutSets(graph, { advisoryId: null, findingIds: null });
assert(badTarget.result === null && badTarget.inputError !== null, "cut_sets with no target is an input error");
var bothTargets = deriveCutSets(graph, { advisoryId: "GHSA-8q59-q68h-6hv4", findingIds: [ghsaFinding.id] });
assert(bothTargets.result === null && bothTargets.inputError !== null, "cut_sets with both targets is an input error");
var unknownFinding = deriveCutSets(graph, { findingIds: ["no-such-finding"] });
assert(unknownFinding.result === null && unknownFinding.inputError !== null && unknownFinding.inputError.includes("Unknown finding id"), "cut_sets with an unknown finding id is an input error");
var emptyAdvisory = deriveBlastRadius(graph, "");
assert(emptyAdvisory.radius === null && emptyAdvisory.inputError !== null, "empty advisory id is an input error, not a radius");
var cfBadDelta = deriveCounterfactual(graph, "e1", []);
assert(cfBadDelta.result === null && cfBadDelta.inputError !== null, "counterfactual with a string remove list is an input error");
function checkSynthetic(name, graphFile, advisoryId) {
  const g = JSON.parse(readFileSync(graphFile, "utf8"));
  const corr = JSON.parse(readFileSync(graphFile.replace(".json", "-correlator-ref.json"), "utf8"));
  const cuts = JSON.parse(readFileSync(graphFile.replace(".json", "-cutsets-ref.json"), "utf8"));
  const radius = JSON.parse(readFileSync(graphFile.replace(".json", "-radius-ref.json"), "utf8"));
  const mine = deriveExposureFindings(g);
  assert(mine.inputError === null, `${name}: correlator no input error (got ${mine.inputError})`);
  eq(mine.findings.length, corr.findings.length, `${name}: finding count matches the correlator (${corr.findings.length})`);
  eq(mine.findings.map((f) => f.id).sort(), corr.findings.map((f) => mirrorFindingId(f)).sort(), `${name}: finding ids match the correlator (translated)`);
  eq(mine.findings.map((f) => f.level).sort(), corr.findings.map((f) => f.level).sort(), `${name}: finding levels match the correlator`);
  eq(mine.findings.map((f) => f.releaseAttribution.status).sort(), corr.findings.map((f) => f.release_attribution.status).sort(), `${name}: release attribution statuses match the correlator`);
  eq(mine.coverage.ambiguousAttributions, corr.coverage.ambiguous_attributions, `${name}: ambiguous attributions match the correlator`);
  eq(mine.coverage.duplicatePathsMerged, corr.coverage.duplicate_paths_merged, `${name}: duplicate paths merged matches the correlator`);
  eq(mine.coverage.excludedChainLinks, corr.coverage.excluded_chain_links, `${name}: excluded chain links match the correlator`);
  eq(mine.coverage.unresolvedChainLinks, corr.coverage.unresolved_chain_links, `${name}: unresolved chain links match the correlator`);
  const mineCuts = deriveCutSets(g, { advisoryId });
  assert(mineCuts.inputError === null, `${name}: cut sets no input error (got ${mineCuts.inputError})`);
  assert(mineCuts.result !== null, `${name}: cut sets result exists`);
  const mc = mineCuts.result;
  eq(mc.cutSets.length, cuts.cut_sets.length, `${name}: cut set count matches cut_sets (${cuts.cut_sets.length})`);
  eq(mc.evaluations, cuts.evaluations, `${name}: cut set evaluations match cut_sets (${cuts.evaluations})`);
  eq(mc.statement, cuts.statement, `${name}: cut set statement matches cut_sets`);
  eq(mc.attributionNote, cuts.attribution_note, `${name}: cut set attribution note matches cut_sets`);
  eq(mc.uncuttableChainEdges.map((e) => e.edgeId).sort(), cuts.uncuttable_chain_edges.map((e) => e.edge_id).sort(), `${name}: uncuttable chain edges match cut_sets`);
  const refSets = cuts.cut_sets.map((s) => s.edges.map((e) => e.edge_id).sort().join(","));
  const mySets = mc.cutSets.map((s) => s.edges.map((e) => e.edgeId).sort().join(","));
  eq(mySets.sort(), refSets.sort(), `${name}: cut set edge sets match cut_sets`);
  for (const refSet of cuts.cut_sets) {
    const mine2 = mc.cutSets.find((s) => s.edges.map((e) => e.edgeId).sort().join(",") === refSet.edges.map((e) => e.edge_id).sort().join(","));
    assert(!!mine2, `${name}: cut set {${refSet.edges.map((e) => e.edge_id).join(", ")}} present`);
    if (mine2) {
      eq(mine2.findingIds, translateFindingIds(refSet.finding_ids, corr.findings), `${name}: cut set {${refSet.edges.map((e) => e.edge_id).join(", ")}} finding ids match (translated)`);
      eq(mine2.verified.eliminates, refSet.verified.eliminates, `${name}: cut set verified.eliminates matches`);
      eq(mine2.verified.minimal, refSet.verified.minimal, `${name}: cut set verified.minimal matches`);
      eq(mine2.verified.byRerun, refSet.verified.by_rerun, `${name}: cut set verified.by_rerun matches`);
    }
  }
  const mineRadius = deriveBlastRadius(g, advisoryId);
  assert(mineRadius.inputError === null, `${name}: radius no input error (got ${mineRadius.inputError})`);
  assert(mineRadius.radius !== null, `${name}: radius exists`);
  const mr = mineRadius.radius;
  for (const bucket of ["components", "scans", "releases", "workloads", "contracts", "analyses"]) {
    eq(mr.affected[bucket].map((m) => m.id).sort(), radius.affected[bucket].map((m) => m.id).sort(), `${name}: radius ${bucket} matches blast_radius`);
  }
  eq(mr.unknown.map((u) => u.leg).sort(), radius.unknown.map((u) => u.leg).sort(), `${name}: radius unknown legs match blast_radius`);
  eq(mr.statement, radius.statement, `${name}: radius statement matches blast_radius`);
  eq(mr.note, radius.note, `${name}: radius note matches blast_radius`);
}
checkSynthetic("synthetic-instance", "./synthetic-instance.json", "GHSA-test-1");
checkSynthetic("synthetic-ambiguous", "./synthetic-ambiguous.json", "GHSA-test-1");
checkSynthetic("synthetic-two-releases", "./synthetic-two-releases.json", "GHSA-test-1");
checkSynthetic("synthetic-shared", "./synthetic-shared.json", "GHSA-test-1");
checkSynthetic("synthetic-superseded", "./synthetic-superseded.json", "GHSA-test-1");
checkSynthetic("synthetic-stale", "./synthetic-stale.json", "GHSA-test-1");
{
  const g = JSON.parse(readFileSync("./synthetic-instance.json", "utf8"));
  const mine = deriveExposureFindings(g);
  assert(mine.findings.length === 1 && mine.findings[0]?.level === "instance", "synthetic-instance: exactly 1 instance finding (no release attribution)");
  assert(mine.findings[0]?.releaseAttribution.status === "unknown", "synthetic-instance: attribution unknown");
  assert(mine.findings[0]?.unknownLegs.some((u) => u.missing_link === "release -> workload"), "synthetic-instance: unknown leg release -> workload present (the mirror names the field unknownLegs; the Python names it unknown \u2014 same missing_link values)");
}
{
  const g = JSON.parse(readFileSync("./synthetic-ambiguous.json", "utf8"));
  const mine = deriveExposureFindings(g);
  assert(mine.findings.length === 2, "synthetic-ambiguous: 2 instance findings (one per scanned resource)");
  assert(mine.coverage.ambiguousAttributions === 1, "synthetic-ambiguous: 1 ambiguous attribution recorded (fail-closed, never guessed)");
  assert(mine.findings.every((f) => f.releaseAttribution.status === "ambiguous"), "synthetic-ambiguous: both findings are ambiguous attribution");
  const cuts = deriveCutSets(g, { advisoryId: "GHSA-test-1" });
  assert(cuts.result !== null && cuts.result.cutSets.length === 4, "synthetic-ambiguous: 4 cut sets");
  eq(cuts.result?.evaluations, 5, "synthetic-ambiguous: 5 cut set evaluations");
}
{
  const g = JSON.parse(readFileSync("./synthetic-two-releases.json", "utf8"));
  const mine = deriveExposureFindings(g);
  assert(mine.findings.length === 2 && mine.findings.every((f) => f.level === "release"), "synthetic-two-releases: 2 release findings (one per followed hop)");
  const cuts = deriveCutSets(g, { advisoryId: "GHSA-test-1" });
  const pair = cuts.result?.cutSets.find((s) => s.edges.length === 2);
  assert(!!pair, "synthetic-two-releases: a size-2 cut set exists ({f1, f2}) \u2014 cutting one hop leaves the other release finding");
  eq(cuts.result?.evaluations, 7, "synthetic-two-releases: 7 cut set evaluations");
}
{
  const g = JSON.parse(readFileSync("./synthetic-shared.json", "utf8"));
  const cuts1 = deriveCutSets(g, { advisoryId: "GHSA-test-1" });
  const cuts2Ref = JSON.parse(readFileSync("./synthetic-shared-cutsets-adv2-ref.json", "utf8"));
  const cuts2 = deriveCutSets(g, { advisoryId: "GHSA-test-2" });
  assert(cuts2.result !== null, "synthetic-shared: second advisory cut sets exist");
  eq(cuts2.result?.cutSets.length, cuts2Ref.cut_sets.length, "synthetic-shared: second advisory cut set count matches cut_sets");
  eq(cuts2.result?.evaluations, cuts2Ref.evaluations, "synthetic-shared: second advisory evaluations match cut_sets");
  const a1 = cuts1.result?.cutSets.find((s) => s.edges.map((e) => e.edgeId).join(",") === "a1");
  assert(a1?.findingIds.length === 1, "synthetic-shared: {a1} eliminates exactly 1 finding (advisory-specific)");
  for (const shared of ["c1", "f1", "h1"]) {
    const set = cuts1.result?.cutSets.find((s) => s.edges.map((e) => e.edgeId).join(",") === shared);
    assert(set?.findingIds.length === 2, `synthetic-shared: {${shared}} eliminates 2 findings (collateral, stated)`);
  }
}
{
  const g = JSON.parse(readFileSync("./synthetic-superseded.json", "utf8"));
  const radius = deriveBlastRadius(g, "GHSA-test-1");
  assert(radius.radius !== null && radius.radius.affected.contracts.length === 0, "synthetic-superseded: the superseded PROTECTS edge is counted and excluded (0 contracts in the radius)");
  assert(radius.radius?.coverage.excludedNonActiveEdges === 1, "synthetic-superseded: coverage records 1 excluded non-active edge (the superseded PROTECTS edge is counted and excluded, matching the module's excluded_non_active_edges)");
}
{
  const g = JSON.parse(readFileSync("./synthetic-stale.json", "utf8"));
  const mine = deriveExposureFindings(g);
  assert(mine.findings.length === 1 && mine.findings[0]?.freshness === "stale", "synthetic-stale: 1 finding, labelled stale (not dropped)");
  const radius = deriveBlastRadius(g, "GHSA-test-1");
  assert(radius.radius?.advisoryFreshness === "stale", "synthetic-stale: radius advisory freshness stale");
  assert(radius.radius?.affected.components[0]?.freshness === "stale", "synthetic-stale: radius component labelled stale");
}
{
  const nodes = [];
  const edges = [];
  nodes.push({ type: "ADVISORY", id: "GHSA-wide-1", kind: "advisory", label: "GHSA-wide-1", source_record_id: null, attributes: { severity: "high", fixed_version: "9.9" } });
  nodes.push({ type: "COMPONENT", id: "pkg:pypi/wide@1.0", kind: "component", label: "pkg:pypi/wide@1.0", source_record_id: null, attributes: { name: "wide", version: "1.0", fixed_version: "9.9" } });
  edges.push({ id: "aw-a", type: "AFFECTS", source: { type: "ADVISORY", id: "GHSA-wide-1" }, target: { type: "COMPONENT", id: "pkg:pypi/wide@1.0" }, status: "active", freshness: "fresh", provenance: { classification: "derived_fact", evidence_id: "probe-inv" } });
  for (let i = 0; i < 500; i++) {
    nodes.push({ type: "SBOM_SCAN", id: `scan-wide-${i}`, kind: "scan", label: `scan-wide-${i}`, source_record_id: null, attributes: {} });
    nodes.push({ type: "RESOURCE", id: `local://ec2_instance/w-${i}`, kind: "ec2_instance", label: `w-${i}`, source_record_id: null, attributes: {} });
    nodes.push({ type: "RESOURCE", id: `local://release_artifact/r-${i}`, kind: "release_artifact", label: `r-${i}`, source_record_id: null, attributes: {} });
    edges.push({ id: `aw-c-${i}`, type: "CONTAINS", source: { type: "SBOM_SCAN", id: `scan-wide-${i}` }, target: { type: "COMPONENT", id: "pkg:pypi/wide@1.0" }, status: "active", freshness: "fresh", provenance: { classification: "derived_fact", evidence_id: "probe-inv" } });
    edges.push({ id: `aw-h-${i}`, type: "HAS_SCAN", source: { type: "RESOURCE", id: `local://ec2_instance/w-${i}` }, target: { type: "SBOM_SCAN", id: `scan-wide-${i}` }, status: "active", freshness: "fresh", provenance: { classification: "derived_fact", evidence_id: "probe-inv" } });
    edges.push({ id: `aw-f-${i}`, type: "CONTAINS", source: { type: "RESOURCE", id: `local://ec2_instance/w-${i}` }, target: { type: "RESOURCE", id: `local://release_artifact/r-${i}` }, status: "active", freshness: "fresh", provenance: { classification: "observed", evidence_id: "probe-inv" } });
  }
  const wide = { ...graph, nodes, edges, coverage: graph.coverage };
  const corr = deriveExposureFindings(wide);
  assert(corr.inputError === null, `wide graph: correlator no input error (got ${corr.inputError})`);
  assert(corr.limitError === false, "wide graph: correlator does NOT hit the 500-finding bound (exactly 500 findings is allowed)");
  assert(corr.findings.length === 500, `wide graph: 500 release findings (got ${corr.findings.length})`);
  assert(corr.findings.every((f) => f.level === "release"), "wide graph: all 500 findings are release-level (clean attribution, one scan per pair)");
  const radius = deriveBlastRadius(wide, "GHSA-wide-1");
  assert(radius.radius === null && radius.limitError === true, "wide graph: radius exceeds the 500-member cap and fails closed (limitError, no partial radius)");
  assert(radius.inputError === null, "wide graph: radius failure is a limit error, not an input error");
  const cuts = deriveCutSets(wide, { advisoryId: "GHSA-wide-1", maxEvaluations: 100 });
  assert(cuts.result === null && cuts.limitError === true, "wide graph: mirror cut-set enumeration hits the evaluation bound and fails closed (limitError, no partial result)");
  eq(wideCutLimitRef.error_type, "CutSetLimitError", "wide graph: module route outcome is the deadline limit (CutSetLimitError)");
  eq(wideCutLimitRef.message, "Cut-set search reached its time limit", "wide graph: module route outcome message is the deadline message");
}
{
  const nodes = [];
  const edges = [];
  for (let a = 0; a < 100; a++) {
    nodes.push({ type: "ADVISORY", id: `GHSA-c-${a}`, kind: "advisory", label: `GHSA-c-${a}`, source_record_id: null, attributes: { severity: a % 2 ? "high" : "medium", fixed_version: "9.9" } });
    nodes.push({ type: "COMPONENT", id: `pkg:pypi/d${a}@1.0`, kind: "component", label: `pkg:pypi/d${a}@1.0`, source_record_id: null, attributes: { name: `d${a}`, version: "1.0", fixed_version: "9.9" } });
    edges.push({ id: `c-a-${a}`, type: "AFFECTS", source: { type: "ADVISORY", id: `GHSA-c-${a}` }, target: { type: "COMPONENT", id: `pkg:pypi/d${a}@1.0` }, status: "active", freshness: "fresh", provenance: { classification: "derived_fact", evidence_id: "probe-inv" } });
    for (let i = 0; i < 5; i++) {
      nodes.push({ type: "SBOM_SCAN", id: `scan-c-${a}-${i}`, kind: "scan", label: `scan-c-${a}-${i}`, source_record_id: null, attributes: {} });
      nodes.push({ type: "RESOURCE", id: `local://ec2_instance/c${a}-${i}`, kind: "ec2_instance", label: `c${a}-${i}`, source_record_id: null, attributes: {} });
      nodes.push({ type: "RESOURCE", id: `local://release_artifact/cr${a}-${i}`, kind: "release_artifact", label: `cr${a}-${i}`, source_record_id: null, attributes: {} });
      edges.push({ id: `c-s-${a}-${i}`, type: "CONTAINS", source: { type: "SBOM_SCAN", id: `scan-c-${a}-${i}` }, target: { type: "COMPONENT", id: `pkg:pypi/d${a}@1.0` }, status: "active", freshness: "fresh", provenance: { classification: "derived_fact", evidence_id: "probe-inv" } });
      edges.push({ id: `c-h-${a}-${i}`, type: "HAS_SCAN", source: { type: "RESOURCE", id: `local://ec2_instance/c${a}-${i}` }, target: { type: "SBOM_SCAN", id: `scan-c-${a}-${i}` }, status: "active", freshness: "fresh", provenance: { classification: "derived_fact", evidence_id: "probe-inv" } });
      edges.push({ id: `c-f-${a}-${i}`, type: "CONTAINS", source: { type: "RESOURCE", id: `local://ec2_instance/c${a}-${i}` }, target: { type: "RESOURCE", id: `local://release_artifact/cr${a}-${i}` }, status: "active", freshness: "fresh", provenance: { classification: "observed", evidence_id: "probe-inv" } });
    }
  }
  for (let i = 0; i < 300; i++) nodes.push({ type: "RESOURCE", id: `local://ec2_instance/pad-${i}`, kind: "ec2_instance", label: `pad-${i}`, source_record_id: null, attributes: {} });
  for (let i = 0; i < 2400; i++) {
    edges.push({ id: `c-x-${i}`, type: "CONTAINS", source: { type: "RESOURCE", id: `local://ec2_instance/pad-${i % 300}` }, target: { type: "RESOURCE", id: `local://ec2_instance/pad-${(i + 1) % 300}` }, status: "active", freshness: "fresh", provenance: { classification: "observed", evidence_id: "probe-inv" } });
  }
  const perf = { ...graph, nodes, edges, coverage: graph.coverage };
  assert(nodes.length === 2e3, `perf graph: 2,000 nodes (got ${nodes.length})`);
  assert(edges.length === 4e3, `perf graph: 4,000 edges (got ${edges.length})`);
  const t0 = Date.now();
  const perfCorr = deriveExposureFindings(perf);
  const tCorr = Date.now() - t0;
  assert(perfCorr.inputError === null, `perf graph: correlator no input error (got ${perfCorr.inputError})`);
  assert(perfCorr.limitError === false, "perf graph: correlator does NOT hit the 500-finding bound");
  assert(perfCorr.findings.length === 500, `perf graph: 500 findings (got ${perfCorr.findings.length})`);
  assert(perfCorr.findings.every((f) => f.level === "release"), "perf graph: all 500 findings are release-level (clean attribution)");
  assert(perfCorr.coverage.ambiguousAttributions === 0, "perf graph: 0 ambiguous attributions");
  const t1 = Date.now();
  const perfRadius = deriveBlastRadius(perf, "GHSA-c-0");
  const tRadius = Date.now() - t1;
  assert(perfRadius.radius !== null, "perf graph: radius exists");
  assert(perfRadius.radius?.affected.releases.length === 5, `perf graph: radius has 5 releases (got ${perfRadius.radius?.affected.releases.length})`);
  assert(perfRadius.radius?.affected.workloads.length === 5, `perf graph: radius has 5 workloads (got ${perfRadius.radius?.affected.workloads.length})`);
  const t2 = Date.now();
  const perfCuts = deriveCutSets(perf, { advisoryId: "GHSA-c-0" });
  const tCuts = Date.now() - t2;
  assert(perfCuts.result !== null, "perf graph: cut sets exist (the enumeration completes, it is not a limit error)");
  assert(perfCuts.result?.cutSets.length === 1, `perf graph: 1 cut set ({c-a-0} \u2014 the only edge shared by all 5 findings) (got ${perfCuts.result?.cutSets.length})`);
  assert(perfCuts.result?.cutSets[0]?.edges.map((e) => e.edgeId).join(",") === "c-a-0", `perf graph: the one cut set is {c-a-0} (got ${perfCuts.result?.cutSets[0]?.edges.map((e) => e.edgeId).join(",")})`);
  assert(perfCuts.result?.evaluations === 577, `perf graph: 577 evaluations (got ${perfCuts.result?.evaluations})`);
  console.log(`PERF: correlator ${tCorr} ms, radius ${tRadius} ms, cut sets ${tCuts} ms (${perfCuts.result?.evaluations} evaluations, ${perfCuts.result?.cutSets.length} set)`);
  console.log(`PERF D2 GATE: ${tCuts <= 5e3 ? "PASS" : "FAIL"} \u2014 cut-set enumeration for one advisory on a 2,000-node / 4,000-edge graph took ${tCuts} ms (gate 5,000 ms)`);
  assert(tCorr <= 5e3, `perf graph: correlator completes within 5 s (took ${tCorr} ms)`);
  assert(tRadius <= 5e3, `perf graph: radius completes within 5 s (took ${tRadius} ms)`);
}
{
  const src = readFileSync("./src/ExposureChains.tsx", "utf8");
  const forbiddenAffirmative = [
    /compromised(?!\s+(?:workload|resource)\s+is\s+not)/i
  ];
  void forbiddenAffirmative;
  const lower = src.toLowerCase();
  assert(lower.includes("no impact score"), "refusal: the page states it computes no impact score");
  assert(lower.includes("no likelihood"), "refusal: the page states it computes no likelihood");
  assert(lower.replace(/[\s*]+/g, " ").includes("no score, no likelihood"), "refusal: the header states no score, no likelihood (comment asterisks normalized out)");
  assert(lower.includes("not an observed compromise"), "refusal: the page states a finding is not an observed compromise");
  assert(lower.includes("not a verified modeled attack path"), "refusal: the page states a finding is not a verified modeled attack path");
  assert(lower.includes("not a recommendation"), "refusal: the cut sets carry the not-a-recommendation statement");
  assert(lower.includes("never a compromised edge"), "refusal: the honest-limits paragraph says never a COMPROMISED edge");
  assert(lower.includes("never an entry point"), "refusal: the honest-limits paragraph says never an entry point");
  assert(!/onClick=\{[^}]*removeEdge/i.test(src), "refusal: no onClick removes an edge from a cut set");
  assert(!/onClick=\{[^}]*applyCut/i.test(src), "refusal: no onClick applies a cut set");
  assert(!/button[^>]*>Remove/i.test(src), "refusal: no Remove button in the page");
  assert(!/type: 'COMPROMISED'/.test(src), "refusal: no COMPROMISED edge is ever constructed");
  assert(!/type: "COMPROMISED"/.test(src), "refusal: no COMPROMISED edge is ever constructed (double quotes)");
  const compromisedUses = [...src.matchAll(/COMPROMISED/g)].map((m) => src.slice(Math.max(0, (m.index ?? 0) - 40), (m.index ?? 0) + 20));
  assert(compromisedUses.every((ctx) => /no COMPROMISED|never a COMPROMISED/i.test(ctx)), `refusal: every COMPROMISED mention is negated (contexts: ${JSON.stringify(compromisedUses)})`);
  assert(src.includes("This describes which stored evidence the finding depends on; it is not a recommendation"), "refusal: the cut-set statement wording is present verbatim");
  assert(chainSub.edges.length === 5, "refusal: the chain subgraph has exactly 5 edges (4 chain + 1 PROTECTS context), never a joined path across findings");
  assert(!chainSub.edges.some((e) => e.type === "AFFECTS" && e.source.id === "PYSEC-2023-74"), "refusal: the GHSA chain subgraph contains no PYSEC edge");
}
console.log(`
DERIVATION TEST PASSED: ${passed} assertions, ${failed} failures`);
if (failed > 0) {
  console.log(`DERIVATION TEST FAILED: ${failed} failures`);
  process.exit(1);
}
