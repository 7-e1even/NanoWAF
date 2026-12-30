import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { Link } from '@tanstack/react-router'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Globe,
  Loader2,
  Lock,
  Move,
  Pause,
  Pencil,
  Play,
  Plus,
  Radar,
  RotateCcw,
  Send,
  Server,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  Wifi,
  X,
  XCircle,
  ZoomIn,
  ZoomOut,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  DashboardResponse,
  GuardMode,
  InspectionDecision,
  RouteConfig,
  SecurityEvent,
  SiteTrafficCounter,
  SslCertConfig,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatLatencyUs, formatNumber } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { NanoWafLogo } from '@/components/nanowaf-logo'

export interface TrafficTopologyProps {
  sites: RouteConfig[]
  siteStats: Record<string, SiteTrafficCounter>
  certs?: SslCertConfig[]
  tlsActive?: boolean
  dashboard?: DashboardResponse | null
  recentEvents?: SecurityEvent[]
  proxyListen?: string
  selectedSiteName?: string | null
  onSelectSite?: (site: RouteConfig | null) => void
  onEditSite?: (site: RouteConfig) => void
  onAddSite?: () => void
  compact?: boolean
  className?: string
}

interface Point {
  x: number
  y: number
}

interface BezierCurve {
  id: string
  p0: Point
  p1: Point
  p2: Point
  p3: Point
  d: string
  kind: 'ingress' | 'egress' | 'block' | 'deceive'
  siteId?: string
  upstreamKey?: string
  active: boolean
  maintenance?: boolean
  hasAttacks?: boolean
  hasDeceived?: boolean
  highlighted: boolean
  dimmed: boolean
}

interface UpstreamNode {
  key: string
  url: string
  protocol: 'HTTP' | 'HTTPS'
  hostPort: string
  siteIds: string[]
  siteNames: string[]
  isLoadBalanced: boolean
  forwardedCount: number
  anyActive: boolean
  allMaintenance: boolean
}

type ProbeResult =
  | { status: 'loading' }
  | {
      status: 'reachable'
      statusCode?: number | null
      latencyMs: number
    }
  | {
      status: 'unreachable'
      error?: string | null
    }

type VerdictKind = 'allow' | 'block' | 'deceive' | 'monitor'

interface LiveVerdict {
  id: string
  kind: VerdictKind
  title: string
  detail: string
  latencyUs?: number
  simulated?: boolean
}

interface BurstPacket {
  id: number
  stage: 1 | 2
  progress: number
  speed: number
  kind: VerdictKind
  siteId: string
  upstreamKey?: string
  radius: number
}

interface AmbientPacket {
  curveId: string
  offset: number
  speed: number
  color: string
  radius: number
}

const MAX_VISIBLE_SITES = 5

const MODE_META: Record<
  GuardMode,
  { en: string; zh: string; dot: string; badge: string }
> = {
  deceive: {
    en: 'Deceive',
    zh: '反AI欺骗',
    dot: 'bg-amber-500',
    badge:
      'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  block: {
    en: 'Hard Block',
    zh: '硬阻断',
    dot: 'bg-red-500',
    badge: 'border-red-500/35 bg-red-500/10 text-red-700 dark:text-red-300',
  },
  monitor: {
    en: 'Monitor',
    zh: '观察模式',
    dot: 'bg-sky-500',
    badge: 'border-sky-500/35 bg-sky-500/10 text-sky-700 dark:text-sky-300',
  },
}

const COLORS = {
  allow: '#10b981',
  block: '#ef4444',
  deceive: '#f59e0b',
  monitor: '#0ea5e9',
  brand: '#ea580c',
  muted: '#94a3b8',
}

function cubicPoint(
  p0: Point,
  p1: Point,
  p2: Point,
  p3: Point,
  t: number
): Point {
  const u = 1 - t
  const tt = t * t
  const uu = u * u
  const uuu = uu * u
  const ttt = tt * t
  return {
    x: uuu * p0.x + 3 * uu * t * p1.x + 3 * u * tt * p2.x + ttt * p3.x,
    y: uuu * p0.y + 3 * uu * t * p1.y + 3 * u * tt * p2.y + ttt * p3.y,
  }
}

function parseUpstreamDisplay(raw: string): {
  protocol: 'HTTP' | 'HTTPS'
  hostPort: string
} {
  const trimmed = raw.trim()
  try {
    const parsed = new URL(
      trimmed.includes('://') ? trimmed : `http://${trimmed}`
    )
    const protocol = parsed.protocol === 'https:' ? 'HTTPS' : 'HTTP'
    const hostPort = `${parsed.host}${parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : ''}`
    return { protocol, hostPort }
  } catch {
    const isHttps = trimmed.toLowerCase().startsWith('https://')
    return {
      protocol: isHttps ? 'HTTPS' : 'HTTP',
      hostPort: trimmed.replace(/^https?:\/\//i, ''),
    }
  }
}

function getSiteUpstreams(site: RouteConfig): string[] {
  const list =
    site.upstreams && site.upstreams.length > 0
      ? site.upstreams
      : site.upstream
        ? [site.upstream]
        : []
  return Array.from(new Set(list.map((u) => u.trim()).filter(Boolean)))
}

function getSiteActiveGates(
  site: RouteConfig,
  t: (en: string, zh: string) => string
): { label: string; tone: string }[] {
  const gates: { label: string; tone: string }[] = []
  if (site.maintenance_mode) {
    gates.push({
      label: t('503 Maint', '维护 503'),
      tone: 'border-destructive/40 bg-destructive/10 text-destructive',
    })
  }
  if (site.cc?.enabled) {
    gates.push({
      label: `CC ${site.cc.max_requests}/${site.cc.window_secs}s`,
      tone: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
    })
  }
  if (site.captcha?.enabled) {
    gates.push({
      label: t('CAPTCHA', '人机'),
      tone: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300',
    })
  }
  if (site.auth?.enabled || site.sso_enabled) {
    gates.push({
      label: site.sso_enabled ? 'SSO' : t('Auth', '认证'),
      tone: 'border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300',
    })
  }
  if (site.tamper?.enabled) {
    gates.push({
      label: t('Anti-Tamper', '防篡改'),
      tone: 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300',
    })
  }
  if (site.waiting_room?.enabled) {
    gates.push({
      label: t('Queue', '等候室'),
      tone: 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300',
    })
  }
  if (site.dynamic_protect?.enabled) {
    gates.push({
      label: t('Dynamic', '动态防护'),
      tone: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300',
    })
  }
  if (site.deceive_enabled) {
    gates.push({
      label: t('Anti-AI', '反AI'),
      tone: 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300',
    })
  }
  return gates
}

function decisionToKind(action: string): VerdictKind {
  if (action === 'block') return 'block'
  if (action === 'deceive' || action === 'tarpit' || action === 'challenge')
    return 'deceive'
  if (action === 'monitor') return 'monitor'
  return 'allow'
}

export function TrafficTopology({
  sites,
  siteStats,
  certs = [],
  tlsActive = false,
  dashboard,
  recentEvents = [],
  proxyListen,
  selectedSiteName,
  onSelectSite,
  onEditSite,
  onAddSite,
  compact = false,
  className,
}: TrafficTopologyProps) {
  const { t } = useI18n()
  const rawUid = useId()
  const uid = useMemo(() => rawUid.replace(/[^a-zA-Z0-9_-]/g, ''), [rawUid])

  const [internalSelectedId, setInternalSelectedId] = useState<string | null>(
    null
  )
  const [hoveredSiteId, setHoveredSiteId] = useState<string | null>(null)
  const [hoveredUpstreamKey, setHoveredUpstreamKey] = useState<string | null>(
    null
  )
  const [page, setPage] = useState(0)
  const [paused, setPaused] = useState(false)
  const [probingAll, setProbingAll] = useState(false)
  const [probes, setProbes] = useState<Record<string, ProbeResult>>({})
  const [simulatingKind, setSimulatingKind] = useState<
    null | 'clean' | 'attack' | 'honeypot'
  >(null)
  const [verdict, setVerdict] = useState<LiveVerdict | null>(null)

  // Node impact flash overlays (never remount parent cards or port refs)
  const [wafFlash, setWafFlash] = useState<{
    kind: VerdictKind
    seq: number
  } | null>(null)
  const [sinkFlash, setSinkFlash] = useState<{
    target: 'block' | 'deceive'
    seq: number
  } | null>(null)
  const [upstreamFlash, setUpstreamFlash] = useState<Record<string, number>>({})

  const viewportRef = useRef<HTMLDivElement | null>(null)
  const stageRef = useRef<HTMLDivElement | null>(null)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const portRefs = useRef<Map<string, HTMLSpanElement>>(new Map())
  const [stageSize, setStageSize] = useState<{ w: number; h: number }>({
    w: 0,
    h: 0,
  })
  const [curves, setCurves] = useState<BezierCurve[]>([])
  const curvesRef = useRef<BezierCurve[]>([])

  // Interactive drag (individual nodes + canvas pan/zoom)
  const [nodeOffsets, setNodeOffsets] = useState<Record<string, Point>>({})
  const nodeOffsetsRef = useRef<Record<string, Point>>({})
  const [pan, setPan] = useState<Point>({ x: 0, y: 0 })
  const panRef = useRef<Point>({ x: 0, y: 0 })
  const [zoom, setZoom] = useState<number>(1)
  const zoomRef = useRef<number>(1)
  const [draggingKey, setDraggingKey] = useState<string | null>(null)
  const [isPanning, setIsPanning] = useState(false)
  const suppressClickRef = useRef(false)
  const dragSessionRef = useRef<
    | {
        kind: 'node'
        key: string
        startClientX: number
        startClientY: number
        origX: number
        origY: number
        moved: boolean
      }
    | {
        kind: 'pan'
        startClientX: number
        startClientY: number
        origX: number
        origY: number
        moved: boolean
      }
    | null
  >(null)

  useEffect(() => {
    nodeOffsetsRef.current = nodeOffsets
  }, [nodeOffsets])
  useEffect(() => {
    panRef.current = pan
  }, [pan])
  useEffect(() => {
    zoomRef.current = zoom
  }, [zoom])

  const hasCustomLayout = useMemo(
    () =>
      zoom !== 1 ||
      pan.x !== 0 ||
      pan.y !== 0 ||
      Object.values(nodeOffsets).some((p) => p.x !== 0 || p.y !== 0),
    [zoom, pan, nodeOffsets]
  )

  const resetLayout = useCallback(() => {
    setNodeOffsets({})
    setPan({ x: 0, y: 0 })
    setZoom(1)
  }, [])

  const adjustZoom = useCallback((delta: number) => {
    setZoom((prev) =>
      Math.round(Math.min(1.5, Math.max(0.65, prev + delta)) * 100) / 100
    )
  }, [])

  const beginNodeDrag = useCallback(
    (nodeKey: string, e: React.PointerEvent<HTMLElement>) => {
      if (e.button !== 0) return
      const target = e.target as HTMLElement | null
      if (target?.closest('button, input, select, textarea')) return
      e.stopPropagation()
      const orig = nodeOffsetsRef.current[nodeKey] ?? { x: 0, y: 0 }
      dragSessionRef.current = {
        kind: 'node',
        key: nodeKey,
        startClientX: e.clientX,
        startClientY: e.clientY,
        origX: orig.x,
        origY: orig.y,
        moved: false,
      }
    },
    []
  )

  const handleCanvasPointerDown = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (e.button !== 0) return
      const target = e.target as HTMLElement | null
      if (
        target?.closest(
          '[data-topology-node], [data-topology-ui], button, a, input, select'
        )
      ) {
        return
      }
      dragSessionRef.current = {
        kind: 'pan',
        startClientX: e.clientX,
        startClientY: e.clientY,
        origX: panRef.current.x,
        origY: panRef.current.y,
        moved: false,
      }
      setIsPanning(true)
    },
    []
  )

  useEffect(() => {
    const viewport = viewportRef.current
    if (!viewport) return
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return
      e.preventDefault()
      adjustZoom(e.deltaY < 0 ? 0.1 : -0.1)
    }
    viewport.addEventListener('wheel', onWheel, { passive: false })
    return () => viewport.removeEventListener('wheel', onWheel)
  }, [adjustZoom])

  useEffect(() => {
    const onPointerMove = (e: PointerEvent) => {
      const session = dragSessionRef.current
      if (!session) return
      const rawDx = e.clientX - session.startClientX
      const rawDy = e.clientY - session.startClientY

      if (!session.moved && Math.hypot(rawDx, rawDy) > 4) {
        session.moved = true
        if (session.kind === 'node') {
          setDraggingKey(session.key)
        }
      }
      if (!session.moved) return

      if (session.kind === 'node') {
        const scale = zoomRef.current || 1
        const nextX = Math.round(session.origX + rawDx / scale)
        const nextY = Math.round(session.origY + rawDy / scale)
        setNodeOffsets((prev) => ({
          ...prev,
          [session.key]: { x: nextX, y: nextY },
        }))
      } else {
        setPan({
          x: Math.round(session.origX + rawDx),
          y: Math.round(session.origY + rawDy),
        })
      }
    }

    const onPointerUp = () => {
      const session = dragSessionRef.current
      if (!session) return
      if (session.moved) {
        suppressClickRef.current = true
        window.setTimeout(() => {
          suppressClickRef.current = false
        }, 120)
      }
      dragSessionRef.current = null
      setDraggingKey(null)
      setIsPanning(false)
    }

    window.addEventListener('pointermove', onPointerMove)
    window.addEventListener('pointerup', onPointerUp)
    window.addEventListener('pointercancel', onPointerUp)
    return () => {
      window.removeEventListener('pointermove', onPointerMove)
      window.removeEventListener('pointerup', onPointerUp)
      window.removeEventListener('pointercancel', onPointerUp)
    }
  }, [])

  const getNodeStyle = (nodeKey: string): React.CSSProperties | undefined => {
    const off = nodeOffsets[nodeKey]
    if (!off || (off.x === 0 && off.y === 0)) return undefined
    return {
      transform: `translate3d(${off.x}px, ${off.y}px, 0)`,
    }
  }

  // Particle state stored in refs for zero-re-render 60fps canvas animation
  const burstsRef = useRef<BurstPacket[]>([])
  const burstSeqRef = useRef(1)
  const seenEventIdsRef = useRef<Set<string>>(new Set())
  const prevTotalsRef = useRef<{
    access: number
    blocked: number
    deceived: number
  } | null>(null)

  const registerPort = useCallback(
    (key: string) => (el: HTMLSpanElement | null) => {
      if (el) {
        portRefs.current.set(key, el)
      } else {
        portRefs.current.delete(key)
      }
    },
    []
  )

  // Resolve selected site from prop or internal click
  const activeSelectedSite = useMemo(() => {
    if (selectedSiteName && selectedSiteName !== '__all__') {
      const byName = sites.find((s) => s.name === selectedSiteName)
      if (byName) return byName
    }
    if (internalSelectedId) {
      return sites.find((s) => s.id === internalSelectedId) ?? null
    }
    return null
  }, [sites, selectedSiteName, internalSelectedId])

  const totalPages = Math.max(1, Math.ceil(sites.length / MAX_VISIBLE_SITES))
  const safePage = Math.min(page, totalPages - 1)

  const visibleSites = useMemo(() => {
    if (sites.length <= MAX_VISIBLE_SITES) return sites
    const start = safePage * MAX_VISIBLE_SITES
    const slice = sites.slice(start, start + MAX_VISIBLE_SITES)
    if (
      activeSelectedSite &&
      !slice.some((s) => s.id === activeSelectedSite.id)
    ) {
      return [activeSelectedSite, ...slice.slice(0, MAX_VISIBLE_SITES - 1)]
    }
    return slice
  }, [sites, safePage, activeSelectedSite])

  // Deduplicated Real Origin Upstreams mapped to visible sites
  const upstreamNodes = useMemo<UpstreamNode[]>(() => {
    const map = new Map<string, UpstreamNode>()
    for (const site of visibleSites) {
      const ups = getSiteUpstreams(site)
      const st = siteStats[site.name]
      const cleanForwarded = st
        ? Math.max(0, st.access - st.blocked - st.deceived)
        : 0
      const perUpForwarded =
        ups.length > 0 ? Math.round(cleanForwarded / ups.length) : 0
      const siteActive = site.enabled && !site.maintenance_mode

      for (const url of ups) {
        const key = url.toLowerCase()
        const existing = map.get(key)
        if (existing) {
          if (!existing.siteIds.includes(site.id)) {
            existing.siteIds.push(site.id)
            existing.siteNames.push(site.name)
          }
          existing.isLoadBalanced = existing.isLoadBalanced || ups.length > 1
          existing.forwardedCount += perUpForwarded
          existing.anyActive = existing.anyActive || siteActive
          existing.allMaintenance =
            existing.allMaintenance && Boolean(site.maintenance_mode)
        } else {
          const { protocol, hostPort } = parseUpstreamDisplay(url)
          map.set(key, {
            key,
            url,
            protocol,
            hostPort,
            siteIds: [site.id],
            siteNames: [site.name],
            isLoadBalanced: ups.length > 1,
            forwardedCount: perUpForwarded,
            anyActive: siteActive,
            allMaintenance: Boolean(site.maintenance_mode),
          })
        }
      }
    }
    return Array.from(map.values())
  }, [visibleSites, siteStats])

  // Determine focus highlight set (selected or hovered)
  const focusSiteIds = useMemo<Set<string> | null>(() => {
    if (hoveredUpstreamKey) {
      const up = upstreamNodes.find((u) => u.key === hoveredUpstreamKey)
      return up ? new Set(up.siteIds) : null
    }
    if (hoveredSiteId) return new Set([hoveredSiteId])
    if (activeSelectedSite) return new Set([activeSelectedSite.id])
    return null
  }, [hoveredUpstreamKey, hoveredSiteId, activeSelectedSite, upstreamNodes])

  const focusUpstreamKeys = useMemo<Set<string> | null>(() => {
    if (hoveredUpstreamKey) return new Set([hoveredUpstreamKey])
    if (!focusSiteIds) return null
    const keys = new Set<string>()
    for (const up of upstreamNodes) {
      if (up.siteIds.some((id) => focusSiteIds.has(id))) {
        keys.add(up.key)
      }
    }
    return keys
  }, [hoveredUpstreamKey, focusSiteIds, upstreamNodes])

  const spawnBurst = useCallback(
    (kind: VerdictKind, siteId: string, upstreamKey?: string) => {
      const next: BurstPacket = {
        id: burstSeqRef.current++,
        stage: 1,
        progress: 0,
        speed: kind === 'allow' ? 1.45 : 1.65,
        kind,
        siteId,
        upstreamKey,
        radius: 4.8,
      }
      burstsRef.current = [...burstsRef.current.slice(-18), next]
    },
    []
  )

  // Observe live recent events and telemetry deltas to trigger authentic burst packets
  useEffect(() => {
    if (visibleSites.length === 0) return

    if (recentEvents.length > 0) {
      const isInitialSeed = seenEventIdsRef.current.size === 0
      const fresh: SecurityEvent[] = []
      for (const ev of recentEvents) {
        if (!seenEventIdsRef.current.has(ev.request_id)) {
          seenEventIdsRef.current.add(ev.request_id)
          if (!isInitialSeed) fresh.push(ev)
        }
      }
      if (seenEventIdsRef.current.size > 200) {
        seenEventIdsRef.current = new Set(recentEvents.map((e) => e.request_id))
      }

      if (fresh.length > 0) {
        const latest = fresh[0]
        const matchedSite =
          visibleSites.find((s) => s.name === latest.route_name) ??
          visibleSites[0]
        const kind = decisionToKind(latest.action)
        const ups = getSiteUpstreams(matchedSite)
        spawnBurst(kind, matchedSite.id, ups[0]?.toLowerCase())
        setVerdict({
          id: latest.request_id,
          kind,
          title:
            kind === 'block'
              ? tr(`Blocked ${latest.client_ip}`, `拦截 ${latest.client_ip}`)
              : kind === 'deceive'
                ? tr(
                    `Honeypot trapped ${latest.client_ip}`,
                    `蜜罐捕获 ${latest.client_ip}`
                  )
                : tr(`Monitored ${latest.client_ip}`, `观察 ${latest.client_ip}`),
          detail: `${latest.method} ${latest.path} · ${latest.reason}`,
          latencyUs: latest.latency_us,
        })
      } else if (isInitialSeed && recentEvents[0]) {
        const latest = recentEvents[0]
        const kind = decisionToKind(latest.action)
        setVerdict((prev) =>
          prev
            ? prev
            : {
                id: latest.request_id,
                kind,
                title:
                  kind === 'block'
                    ? tr(
                        `Last block · ${latest.client_ip}`,
                        `最近拦截 · ${latest.client_ip}`
                      )
                    : kind === 'deceive'
                      ? tr(
                          `Last trap · ${latest.client_ip}`,
                          `最近蜜罐 · ${latest.client_ip}`
                        )
                      : tr(
                          `Last event · ${latest.client_ip}`,
                          `最近事件 · ${latest.client_ip}`
                        ),
                detail: `${latest.method} ${latest.path} · ${latest.reason}`,
                latencyUs: latest.latency_us,
              }
        )
      }
    }

    const analytics = dashboard?.analytics
    if (analytics) {
      const prev = prevTotalsRef.current
      if (prev) {
        const dBlock = analytics.blocked_total - prev.blocked
        const dDeceive = analytics.deceived_total - prev.deceived
        const dClean =
          analytics.access_total -
          prev.access -
          Math.max(0, dBlock) -
          Math.max(0, dDeceive)

        const targetSite = activeSelectedSite ?? visibleSites[0]
        const targetUp = getSiteUpstreams(targetSite)[0]?.toLowerCase()

        if (dClean > 0 && targetSite.enabled && !targetSite.maintenance_mode) {
          spawnBurst('allow', targetSite.id, targetUp)
        }
        if (dBlock > 0) {
          spawnBurst('block', targetSite.id, targetUp)
        }
        if (dDeceive > 0) {
          spawnBurst('deceive', targetSite.id, targetUp)
        }
      }
      prevTotalsRef.current = {
        access: analytics.access_total,
        blocked: analytics.blocked_total,
        deceived: analytics.deceived_total,
      }
    }
  }, [recentEvents, dashboard, visibleSites, activeSelectedSite, spawnBurst])

  // Measure DOM port coordinates -> compute cubic Bezier curves
  const recomputeCurves = useCallback(() => {
    const stage = stageRef.current
    if (!stage) return
    const rect = stage.getBoundingClientRect()
    const w = Math.round(stage.offsetWidth)
    const h = Math.round(stage.offsetHeight)
    if (w === 0 || h === 0 || rect.width === 0 || rect.height === 0) return

    const scale = zoomRef.current || 1

    setStageSize((prev) => (prev.w === w && prev.h === h ? prev : { w, h }))

    const getCenter = (key: string): Point | null => {
      const el = portRefs.current.get(key)
      if (!el) return null
      const r = el.getBoundingClientRect()
      return {
        x: (r.left - rect.left + r.width / 2) / scale,
        y: (r.top - rect.top + r.height / 2) / scale,
      }
    }

    const wafIn = getCenter('waf:in')
    const wafOut = getCenter('waf:out')
    const wafBlock = getCenter('waf:block')
    const wafDeceive = getCenter('waf:deceive')
    const sinkBlock = getCenter('sink:block')
    const sinkDeceive = getCenter('sink:deceive')

    const next: BezierCurve[] = []

    if (wafIn) {
      const count = visibleSites.length
      visibleSites.forEach((site, idx) => {
        const start = getCenter(`site:${site.id}`)
        if (!start) return
        const spread =
          count > 1
            ? Math.max(-24, Math.min(24, (idx - (count - 1) / 2) * 10))
            : 0
        const end: Point = { x: wafIn.x, y: wafIn.y + spread }
        const dx = Math.max(44, Math.abs(end.x - start.x) * 0.48)
        const p1: Point = { x: start.x + dx, y: start.y }
        const p2: Point = { x: end.x - dx, y: end.y }
        const st = siteStats[site.name]
        const highlighted = focusSiteIds ? focusSiteIds.has(site.id) : false
        const dimmed = Boolean(focusSiteIds && !highlighted)

        next.push({
          id: `ingress:${site.id}`,
          p0: start,
          p1,
          p2,
          p3: end,
          d: `M ${start.x} ${start.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${end.x} ${end.y}`,
          kind: 'ingress',
          siteId: site.id,
          active: site.enabled,
          maintenance: Boolean(site.maintenance_mode),
          hasAttacks: (st?.blocked ?? 0) > 0,
          hasDeceived: (st?.deceived ?? 0) > 0,
          highlighted,
          dimmed,
        })
      })
    }

    if (wafOut) {
      const count = upstreamNodes.length
      upstreamNodes.forEach((up, idx) => {
        const end = getCenter(`up:${up.key}`)
        if (!end) return
        const spread =
          count > 1
            ? Math.max(-24, Math.min(24, (idx - (count - 1) / 2) * 10))
            : 0
        const start: Point = { x: wafOut.x, y: wafOut.y + spread }
        const dx = Math.max(44, Math.abs(end.x - start.x) * 0.48)
        const p1: Point = { x: start.x + dx, y: start.y }
        const p2: Point = { x: end.x - dx, y: end.y }
        const highlighted = focusUpstreamKeys
          ? focusUpstreamKeys.has(up.key)
          : false
        const dimmed = Boolean(focusUpstreamKeys && !highlighted)

        next.push({
          id: `egress:${up.key}`,
          p0: start,
          p1,
          p2,
          p3: end,
          d: `M ${start.x} ${start.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${end.x} ${end.y}`,
          kind: 'egress',
          upstreamKey: up.key,
          active: up.anyActive,
          maintenance: up.allMaintenance,
          highlighted,
          dimmed,
        })
      })
    }

    if (wafBlock && sinkBlock) {
      const dy = Math.max(22, Math.abs(sinkBlock.y - wafBlock.y) * 0.55)
      const p1: Point = { x: wafBlock.x, y: wafBlock.y + dy }
      const p2: Point = { x: sinkBlock.x, y: sinkBlock.y - dy }
      next.push({
        id: 'sink:block',
        p0: wafBlock,
        p1,
        p2,
        p3: sinkBlock,
        d: `M ${wafBlock.x} ${wafBlock.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${sinkBlock.x} ${sinkBlock.y}`,
        kind: 'block',
        active: true,
        highlighted: Boolean(sinkFlash?.target === 'block'),
        dimmed: false,
      })
    }

    if (wafDeceive && sinkDeceive) {
      const dy = Math.max(22, Math.abs(sinkDeceive.y - wafDeceive.y) * 0.55)
      const p1: Point = { x: wafDeceive.x, y: wafDeceive.y + dy }
      const p2: Point = { x: sinkDeceive.x, y: sinkDeceive.y - dy }
      next.push({
        id: 'sink:deceive',
        p0: wafDeceive,
        p1,
        p2,
        p3: sinkDeceive,
        d: `M ${wafDeceive.x} ${wafDeceive.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${sinkDeceive.x} ${sinkDeceive.y}`,
        kind: 'deceive',
        active: true,
        highlighted: Boolean(sinkFlash?.target === 'deceive'),
        dimmed: false,
      })
    }

    curvesRef.current = next
    setCurves(next)
  }, [
    visibleSites,
    upstreamNodes,
    siteStats,
    focusSiteIds,
    focusUpstreamKeys,
    sinkFlash,
  ])

  useLayoutEffect(() => {
    recomputeCurves()
    const raf = window.requestAnimationFrame(recomputeCurves)
    return () => window.cancelAnimationFrame(raf)
  }, [recomputeCurves, nodeOffsets, zoom])

  useEffect(() => {
    const stage = stageRef.current
    if (!stage) return
    const ro = new ResizeObserver(() => {
      recomputeCurves()
    })
    ro.observe(stage)
    window.addEventListener('resize', recomputeCurves)
    return () => {
      ro.disconnect()
      window.removeEventListener('resize', recomputeCurves)
    }
  }, [recomputeCurves])

  const currentQps = dashboard?.analytics?.current_qps ?? 0
  const hasGlobalBlocks = (dashboard?.analytics?.blocked_total ?? 0) > 0
  const hasGlobalDeceived = (dashboard?.analytics?.deceived_total ?? 0) > 0
  const speedScale = currentQps > 20 ? 1.55 : currentQps > 0 ? 1.25 : 1

  const ambientParticles = useMemo<AmbientPacket[]>(() => {
    const list: AmbientPacket[] = []
    for (const c of curves) {
      if (!c.active) continue
      if (c.kind === 'ingress') {
        list.push({
          curveId: c.id,
          offset: 0,
          speed: 0.34 * speedScale,
          color: COLORS.allow,
          radius: 3.1,
        })
        list.push({
          curveId: c.id,
          offset: 0.5,
          speed: 0.34 * speedScale,
          color: c.hasAttacks ? COLORS.block : COLORS.allow,
          radius: c.hasAttacks ? 3.2 : 2.8,
        })
        if (c.hasDeceived) {
          list.push({
            curveId: c.id,
            offset: 0.78,
            speed: 0.31 * speedScale,
            color: COLORS.deceive,
            radius: 3.0,
          })
        }
      } else if (c.kind === 'egress') {
        list.push({
          curveId: c.id,
          offset: 0.25,
          speed: 0.36 * speedScale,
          color: COLORS.allow,
          radius: 3.2,
        })
        list.push({
          curveId: c.id,
          offset: 0.75,
          speed: 0.36 * speedScale,
          color: COLORS.allow,
          radius: 2.8,
        })
      } else if (c.kind === 'block' && hasGlobalBlocks) {
        list.push({
          curveId: c.id,
          offset: 0.2,
          speed: 0.38 * speedScale,
          color: COLORS.block,
          radius: 2.9,
        })
      } else if (c.kind === 'deceive' && hasGlobalDeceived) {
        list.push({
          curveId: c.id,
          offset: 0.6,
          speed: 0.34 * speedScale,
          color: COLORS.deceive,
          radius: 2.9,
        })
      }
    }
    return list
  }, [curves, speedScale, hasGlobalBlocks, hasGlobalDeceived])

  const ambientRef = useRef<AmbientPacket[]>(ambientParticles)
  useEffect(() => {
    ambientRef.current = ambientParticles
  }, [ambientParticles])

  // 60fps Retina Canvas Particle Engine
  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas || stageSize.w === 0 || stageSize.h === 0) return

    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    canvas.width = Math.round(stageSize.w * dpr)
    canvas.height = Math.round(stageSize.h * dpr)
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    let rafId = 0
    let lastTs = performance.now()
    let elapsed = 0

    const drawComet = (
      curve: BezierCurve,
      t: number,
      color: string,
      radius: number,
      alphaScale: number,
      trailSteps: number
    ) => {
      if (t < 0 || t > 1) return
      const head = cubicPoint(curve.p0, curve.p1, curve.p2, curve.p3, t)

      for (let i = trailSteps; i >= 1; i--) {
        const tt = Math.max(0, t - i * 0.018)
        const pt = cubicPoint(curve.p0, curve.p1, curve.p2, curve.p3, tt)
        const frac = 1 - i / (trailSteps + 1)
        ctx.beginPath()
        ctx.arc(pt.x, pt.y, radius * (0.45 + frac * 0.45), 0, Math.PI * 2)
        ctx.fillStyle = color
        ctx.globalAlpha = frac * 0.35 * alphaScale
        ctx.fill()
      }

      const halo = ctx.createRadialGradient(
        head.x,
        head.y,
        0,
        head.x,
        head.y,
        radius * 3.1
      )
      halo.addColorStop(0, color)
      halo.addColorStop(1, 'transparent')
      ctx.beginPath()
      ctx.arc(head.x, head.y, radius * 3.1, 0, Math.PI * 2)
      ctx.fillStyle = halo
      ctx.globalAlpha = 0.45 * alphaScale
      ctx.fill()

      ctx.beginPath()
      ctx.arc(head.x, head.y, radius, 0, Math.PI * 2)
      ctx.fillStyle = color
      ctx.globalAlpha = 0.95 * alphaScale
      ctx.fill()

      ctx.beginPath()
      ctx.arc(head.x, head.y, radius * 0.45, 0, Math.PI * 2)
      ctx.fillStyle = '#ffffff'
      ctx.globalAlpha = 0.85 * alphaScale
      ctx.fill()
    }

    const render = (now: number) => {
      const dt = Math.min(0.05, Math.max(0, (now - lastTs) / 1000))
      lastTs = now

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      ctx.clearRect(0, 0, stageSize.w, stageSize.h)

      if (!paused && !document.hidden) {
        elapsed += dt

        const byId = new Map(curvesRef.current.map((c) => [c.id, c]))

        for (const p of ambientRef.current) {
          const curve = byId.get(p.curveId)
          if (!curve) continue
          const t = (elapsed * p.speed + p.offset) % 1
          const alpha = curve.dimmed ? 0.18 : curve.highlighted ? 1 : 0.82
          drawComet(curve, t, p.color, p.radius, alpha, 4)
        }

        const remaining: BurstPacket[] = []
        for (const b of burstsRef.current) {
          const nextP = b.progress + dt * b.speed
          if (b.stage === 1) {
            const curve = byId.get(`ingress:${b.siteId}`)
            if (curve) {
              drawComet(
                curve,
                Math.min(1, nextP),
                COLORS[b.kind],
                b.radius,
                1,
                7
              )
            }
            if (nextP >= 1) {
              setWafFlash({ kind: b.kind, seq: b.id })
              remaining.push({
                ...b,
                stage: 2,
                progress: 0,
                speed: b.kind === 'allow' ? 1.5 : 1.7,
              })
            } else {
              remaining.push({ ...b, progress: nextP })
            }
          } else {
            const targetCurveId =
              b.kind === 'block'
                ? 'sink:block'
                : b.kind === 'deceive'
                  ? 'sink:deceive'
                  : b.upstreamKey
                    ? `egress:${b.upstreamKey}`
                    : curvesRef.current.find((c) => c.kind === 'egress')?.id

            const curve = targetCurveId ? byId.get(targetCurveId) : undefined
            if (curve) {
              drawComet(
                curve,
                Math.min(1, nextP),
                COLORS[b.kind],
                b.radius,
                1,
                7
              )
            }
            if (nextP >= 1) {
              if (b.kind === 'block') {
                setSinkFlash({ target: 'block', seq: b.id })
              } else if (b.kind === 'deceive') {
                setSinkFlash({ target: 'deceive', seq: b.id })
              } else if (curve?.upstreamKey) {
                const upKey = curve.upstreamKey
                setUpstreamFlash((prev) => ({ ...prev, [upKey]: b.id }))
              }
            } else {
              remaining.push({ ...b, progress: nextP })
            }
          }
        }
        burstsRef.current = remaining
      }

      ctx.globalAlpha = 1
      rafId = window.requestAnimationFrame(render)
    }

    rafId = window.requestAnimationFrame(render)
    return () => window.cancelAnimationFrame(rafId)
  }, [stageSize, paused])

  // Real Upstream Connectivity Probe
  const probeOneUpstream = useCallback(async (url: string, key: string) => {
    setProbes((prev) => ({ ...prev, [key]: { status: 'loading' } }))
    try {
      const res = await api.testUpstream(url)
      setProbes((prev) => ({
        ...prev,
        [key]: res.reachable
          ? {
              status: 'reachable',
              statusCode: res.status_code,
              latencyMs: res.latency_ms,
            }
          : {
              status: 'unreachable',
              error: res.error || 'Connection timed out or refused',
            },
      }))
    } catch (err) {
      setProbes((prev) => ({
        ...prev,
        [key]: {
          status: 'unreachable',
          error: err instanceof Error ? err.message : 'Probe failed',
        },
      }))
    }
  }, [])

  const probeAllUpstreams = useCallback(async () => {
    if (upstreamNodes.length === 0 || probingAll) return
    setProbingAll(true)
    try {
      await Promise.all(
        upstreamNodes.map((u) => probeOneUpstream(u.url, u.key))
      )
    } finally {
      setProbingAll(false)
    }
  }, [upstreamNodes, probingAll, probeOneUpstream])

  // Real NanoWAF Engine Live Probe Simulation (/api/simulate)
  const runLiveSimulation = useCallback(
    async (kind: 'clean' | 'attack' | 'honeypot') => {
      if (visibleSites.length === 0 || simulatingKind) return
      const targetSite = activeSelectedSite ?? visibleSites[0]
      const ups = getSiteUpstreams(targetSite)
      const host =
        targetSite.hosts?.find((h) => h && h !== '*') || 'demo.nanowaf.local'
      const basePath =
        targetSite.path_prefix && targetSite.path_prefix !== '/'
          ? targetSite.path_prefix.replace(/\/+$/, '')
          : ''

      const randOctet = () => Math.floor(Math.random() * 200) + 20
      const payload: {
        method: string
        path: string
        query: string
        client_ip: string
        headers: Record<string, string>
        body: string
      } =
        kind === 'clean'
          ? {
              method: 'GET',
              path: `${basePath}/`,
              query: 'page=1',
              client_ip: `203.0.113.${randOctet()}`,
              headers: {
                Host: host,
                'User-Agent':
                  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
                Accept:
                  'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.9',
                'Sec-CH-UA':
                  '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
                'Sec-CH-UA-Mobile': '?0',
                'Sec-CH-UA-Platform': '"macOS"',
                'Sec-Fetch-Dest': 'document',
                'Sec-Fetch-Mode': 'navigate',
                'Sec-Fetch-Site': 'none',
              },
              body: '',
            }
          : kind === 'attack'
            ? {
                method: 'GET',
                path: `${basePath}/api/users`,
                query: "id=1' UNION SELECT username,password FROM users--",
                client_ip: `198.51.100.${randOctet()}`,
                headers: {
                  Host: host,
                  'User-Agent': 'Mozilla/5.0 (Security-Probe)',
                },
                body: '',
              }
            : {
                method: 'GET',
                path: '/.env',
                query: '',
                client_ip: `192.0.2.${randOctet()}`,
                headers: {
                  Host: host,
                  'User-Agent': 'sqlmap/1.8.4 (automated-agent)',
                },
                body: '',
              }

      setSimulatingKind(kind)
      try {
        const decision: InspectionDecision = await api.simulate(payload)
        const vKind = decisionToKind(decision.action)
        const effectiveKind: VerdictKind =
          vKind === 'allow' && targetSite.maintenance_mode ? 'block' : vKind

        spawnBurst(effectiveKind, targetSite.id, ups[0]?.toLowerCase())

        const topRule = decision.findings?.[0]?.rule_id
        setVerdict({
          id: decision.request_id || `sim-${Date.now()}`,
          kind: effectiveKind,
          simulated: true,
          latencyUs: decision.latency_us,
          title:
            effectiveKind === 'allow'
              ? tr(
                  `Allowed → ${ups[0] ? parseUpstreamDisplay(ups[0]).hostPort : 'Origin'}`,
                  `洁净放行 → ${ups[0] ? parseUpstreamDisplay(ups[0]).hostPort : '真实源站'}`
                )
              : effectiveKind === 'block'
                ? tr(
                    `Blocked · HTTP ${decision.status_code}`,
                    `硬阻断拦截 · HTTP ${decision.status_code}`
                  )
                : effectiveKind === 'deceive'
                  ? tr(
                      `Deceived · ${decision.tarpit_ms > 0 ? `Tarpit ${decision.tarpit_ms}ms` : 'Honeypot'}`,
                      `蜜罐反制 · ${decision.tarpit_ms > 0 ? `Tarpit ${decision.tarpit_ms}ms` : '诱饵陷阱'}`
                    )
                  : tr(
                      `Monitored · Score ${decision.total_score}`,
                      `观察告警 · 评分 ${decision.total_score}`
                    ),
          detail: topRule
            ? `${payload.method} ${payload.path} · ${topRule} (${tr('score', '评分')} ${decision.total_score})`
            : `${payload.method} ${payload.path} · ${decision.reason || tr('Passed semantic inspection', '语义与协议检测通过')}`,
        })
      } catch (err) {
        toast.error(
          err instanceof Error
            ? err.message
            : tr('Live probe failed', '实景演练请求失败')
        )
      } finally {
        setSimulatingKind(null)
      }
    },
    [visibleSites, activeSelectedSite, simulatingKind, spawnBurst]
  )

  const handleSelectSite = (site: RouteConfig) => {
    const next = activeSelectedSite?.id === site.id ? null : site
    setInternalSelectedId(next?.id ?? null)
    onSelectSite?.(next)
  }

  const mode: GuardMode = dashboard?.mode ?? 'deceive'
  const modeMeta = MODE_META[mode]
  const telemetry = dashboard?.telemetry
  const analytics = dashboard?.analytics

  const totalAccess = analytics?.access_total ?? telemetry?.total_requests ?? 0
  const totalBlocked =
    analytics?.blocked_total ?? telemetry?.blocked_requests ?? 0
  const totalDeceived =
    analytics?.deceived_total ?? telemetry?.deceived_requests ?? 0
  const blockRate =
    totalAccess > 0
      ? (((totalBlocked + totalDeceived) / totalAccess) * 100).toFixed(1)
      : '0.0'

  const listenText = proxyListen
    ? proxyListen.replace(/^0\.0\.0\.0/, '*')
    : t('Reverse Proxy', '反向代理网关')

  return (
    <Card
      className={cn(
        'overflow-hidden rounded-xl border-border/70 shadow-2xs',
        className
      )}
    >
      {/* Header & Interactive Controls */}
      <CardHeader
        className={cn(
          'flex flex-col gap-2.5 border-b border-border/60 bg-card/80 lg:flex-row lg:items-center lg:justify-between',
          compact ? 'px-5 py-3' : 'px-5 py-3.5'
        )}
      >
        <div className='min-w-0 space-y-0.5'>
          <div className='flex flex-wrap items-center gap-2'>
            <CardTitle className='flex items-center gap-2 text-sm font-semibold sm:text-[15px]'>
              <span className='relative flex size-2.5 shrink-0'>
                <span className='absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-500 opacity-70' />
                <span className='relative inline-flex size-2.5 rounded-full bg-emerald-500' />
              </span>
              {t('Live Traffic Topology', '实时流量防护拓扑')}
            </CardTitle>
            <Badge
              variant='outline'
              className={cn(
                'h-5 rounded-full px-2 text-[11px] font-normal',
                modeMeta.badge
              )}
            >
              <span
                className={cn('me-1.5 size-1.5 rounded-full', modeMeta.dot)}
              />
              {t(modeMeta.en, modeMeta.zh)}
            </Badge>
            <span className='hidden font-mono text-[11px] text-muted-foreground 2xl:inline'>
              {t(
                'Public Site → NanoWAF → Real Origin',
                '入口站点 → NanoWAF → 真实源站'
              )}
            </span>
          </div>
          {!compact && (
            <CardDescription className='text-xs'>
              {t(
                'Public domains flow through NanoWAF L0–L3 inspection before reaching hidden origin servers. Click any site to trace its route.',
                '公网域名经 NanoWAF 四层语义检测与门禁过滤后安全回源至隐藏真实站点；点击任意站点可高亮追踪完整链路。'
              )}
            </CardDescription>
          )}
        </div>

        {/* Right Toolbar: Real Engine Live Test + Origin Health Probe + Pause */}
        <div className='flex shrink-0 flex-wrap items-center gap-1.5'>
          {visibleSites.length > 0 && (
            <div className='inline-flex items-center rounded-lg border border-border/70 bg-muted/35 p-0.5'>
              <span className='hidden items-center gap-1 px-2 text-[11px] text-muted-foreground xl:inline-flex'>
                <Sparkles className='size-3 text-orange-500' />
                {t('Live Test', '实景演练')}
              </span>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    type='button'
                    variant='ghost'
                    size='sm'
                    disabled={Boolean(simulatingKind)}
                    onClick={() => runLiveSimulation('clean')}
                    className='h-6.5 gap-1.5 rounded-md px-2 text-xs hover:bg-emerald-500/10 hover:text-emerald-600 dark:hover:text-emerald-400'
                  >
                    {simulatingKind === 'clean' ? (
                      <Loader2 className='size-3 animate-spin' />
                    ) : (
                      <span className='size-1.5 rounded-full bg-emerald-500' />
                    )}
                    {t('Clean', '正常访问')}
                  </Button>
                </TooltipTrigger>
                <TooltipContent>
                  {t(
                    'Send a clean request through NanoWAF to watch it pass to the real origin',
                    '调用真实 WAF 引擎发包，观察洁净流量放行至后端真实站点'
                  )}
                </TooltipContent>
              </Tooltip>

              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    type='button'
                    variant='ghost'
                    size='sm'
                    disabled={Boolean(simulatingKind)}
                    onClick={() => runLiveSimulation('attack')}
                    className='h-6.5 gap-1.5 rounded-md px-2 text-xs hover:bg-red-500/10 hover:text-red-600 dark:hover:text-red-400'
                  >
                    {simulatingKind === 'attack' ? (
                      <Loader2 className='size-3 animate-spin' />
                    ) : (
                      <span className='size-1.5 rounded-full bg-red-500' />
                    )}
                    {t('SQLi Attack', '攻击拦截')}
                  </Button>
                </TooltipTrigger>
                <TooltipContent>
                  {t(
                    'Send a live SQL injection probe to see NanoWAF block it before reaching the origin',
                    '发送真实 SQL 注入载荷经 NanoWAF AST 引擎演练盾前阻断'
                  )}
                </TooltipContent>
              </Tooltip>

              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    type='button'
                    variant='ghost'
                    size='sm'
                    disabled={Boolean(simulatingKind)}
                    onClick={() => runLiveSimulation('honeypot')}
                    className='h-6.5 gap-1.5 rounded-md px-2 text-xs hover:bg-amber-500/10 hover:text-amber-600 dark:hover:text-amber-400'
                  >
                    {simulatingKind === 'honeypot' ? (
                      <Loader2 className='size-3 animate-spin' />
                    ) : (
                      <span className='size-1.5 rounded-full bg-amber-500' />
                    )}
                    {t('AI Scanner', 'AI 蜜罐')}
                  </Button>
                </TooltipTrigger>
                <TooltipContent>
                  {t(
                    'Simulate a /.env scanner probe to watch NanoWAF deflect it into the honeypot sinkhole',
                    '模拟扫描器探测 /.env，观察 NanoWAF 将其分流至蜜罐黑洞'
                  )}
                </TooltipContent>
              </Tooltip>
            </div>
          )}

          {upstreamNodes.length > 0 && (
            <Button
              type='button'
              variant='outline'
              size='sm'
              onClick={probeAllUpstreams}
              disabled={probingAll}
              className='h-7.5 gap-1.5 bg-card px-2.5 text-xs'
            >
              {probingAll ? (
                <Loader2 className='size-3.5 animate-spin' />
              ) : (
                <Wifi className='size-3.5 text-emerald-500' />
              )}
              {t('Probe Origins', '检测源站')}
            </Button>
          )}

          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type='button'
                variant='outline'
                size='icon'
                className='size-7.5 bg-card'
                onClick={() => setPaused((p) => !p)}
                aria-label={
                  paused
                    ? t('Resume animation', '恢复流动动画')
                    : t('Pause animation', '暂停流动动画')
                }
              >
                {paused ? (
                  <Play className='size-3.5' />
                ) : (
                  <Pause className='size-3.5' />
                )}
              </Button>
            </TooltipTrigger>
            <TooltipContent>
              {paused
                ? t('Resume live traffic animation', '恢复实时流量动画')
                : t('Pause animation', '暂停实时流量动画')}
            </TooltipContent>
          </Tooltip>
        </div>
      </CardHeader>

      <CardContent className='p-0'>
        {sites.length === 0 ? (
          <div className='topology-dot-grid relative px-6 py-10'>
            <div className='mx-auto flex max-w-3xl flex-col items-center justify-between gap-6 md:flex-row'>
              <div className='flex w-56 flex-col items-center rounded-xl border border-dashed border-border bg-card/85 p-4 text-center'>
                <Globe className='mb-2 size-7 text-muted-foreground' />
                <div className='text-sm font-medium'>
                  {t('Public Entry Site', '公网入口站点')}
                </div>
                <div className='mt-0.5 text-xs text-muted-foreground'>
                  {t('Bind domains & route prefixes', '绑定对外域名与路径前缀')}
                </div>
              </div>

              <ArrowRight className='size-5 shrink-0 rotate-90 text-muted-foreground/50 md:rotate-0' />

              <div className='flex w-60 flex-col items-center rounded-xl border border-orange-500/40 bg-card p-4 text-center shadow-sm'>
                <NanoWafLogo className='mb-2 size-9' />
                <div className='text-sm font-semibold'>
                  {t('NanoWAF Gateway', 'NanoWAF 防护网关')}
                </div>
                <div className='mt-0.5 font-mono text-xs text-muted-foreground'>
                  {listenText} · {t('Ready', '已就绪')}
                </div>
              </div>

              <ArrowRight className='size-5 shrink-0 rotate-90 text-muted-foreground/50 md:rotate-0' />

              <div className='flex w-56 flex-col items-center rounded-xl border border-dashed border-border bg-card/85 p-4 text-center'>
                <Server className='mb-2 size-7 text-muted-foreground' />
                <div className='text-sm font-medium'>
                  {t('Real Origin Server', '后端真实站点')}
                </div>
                <div className='mt-0.5 text-xs text-muted-foreground'>
                  {t('Hidden behind WAF reverse proxy', '隐藏真实源站 IP 与端口')}
                </div>
              </div>
            </div>

            <div className='mt-6 flex justify-center'>
              {onAddSite ? (
                <Button size='sm' onClick={onAddSite} className='gap-1.5'>
                  <Plus className='size-4' />
                  {t('Add First Protected Site', '添加首个防护应用')}
                </Button>
              ) : (
                <Button size='sm' asChild className='gap-1.5'>
                  <Link to='/sites'>
                    <Plus className='size-4' />
                    {t('Configure Protected Sites', '前往接入防护应用')}
                  </Link>
                </Button>
              )}
            </div>
          </div>
        ) : (
          <>
            <div
              ref={viewportRef}
              onPointerDown={handleCanvasPointerDown}
              style={{ backgroundPosition: `${pan.x}px ${pan.y}px` }}
              className={cn(
                'topology-dot-grid relative overflow-hidden bg-muted/20 select-none dark:bg-zinc-950/50',
                isPanning ? 'cursor-grabbing' : 'cursor-grab'
              )}
            >
              <div
                ref={stageRef}
                style={{
                  transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${zoom})`,
                  transformOrigin: 'center center',
                }}
                className={cn(
                  'relative w-full min-w-[840px] px-5 sm:px-7',
                  compact ? 'py-5' : 'py-6'
                )}
              >
                {/* Vector SVG Rail Layer */}
                <svg
                  className='pointer-events-none absolute inset-0 size-full overflow-visible'
                  width={stageSize.w || undefined}
                  height={stageSize.h || undefined}
                  aria-hidden='true'
                >
                  <defs>
                    <linearGradient
                      id={`${uid}-grad-allow`}
                      x1='0%'
                      y1='0%'
                      x2='100%'
                      y2='0%'
                    >
                      <stop offset='0%' stopColor='#10b981' stopOpacity='0.5' />
                      <stop
                        offset='100%'
                        stopColor='#10b981'
                        stopOpacity='0.95'
                      />
                    </linearGradient>
                    <linearGradient
                      id={`${uid}-grad-ingress`}
                      x1='0%'
                      y1='0%'
                      x2='100%'
                      y2='0%'
                    >
                      <stop offset='0%' stopColor='#0ea5e9' stopOpacity='0.55' />
                      <stop
                        offset='55%'
                        stopColor='#10b981'
                        stopOpacity='0.8'
                      />
                      <stop
                        offset='100%'
                        stopColor='#ea580c'
                        stopOpacity='0.9'
                      />
                    </linearGradient>
                  </defs>

                  {curves.map((c) => {
                    const isBlock = c.kind === 'block'
                    const isDeceive = c.kind === 'deceive'
                    const isEgress = c.kind === 'egress'

                    const baseStroke = !c.active
                      ? 'var(--border)'
                      : c.maintenance
                        ? COLORS.deceive
                        : isBlock
                          ? COLORS.block
                          : isDeceive
                            ? COLORS.deceive
                            : isEgress
                              ? `url(#${uid}-grad-allow)`
                              : `url(#${uid}-grad-ingress)`

                    const baseOpacity = c.dimmed
                      ? 0.16
                      : !c.active
                        ? 0.45
                        : c.highlighted
                          ? 0.9
                          : isBlock || isDeceive
                            ? 0.35
                            : 0.45

                    const dashOpacity = c.dimmed
                      ? 0.12
                      : !c.active
                        ? 0
                        : c.highlighted
                          ? 0.95
                          : isBlock || isDeceive
                            ? 0.5
                            : 0.72

                    const dashClass = paused
                      ? ''
                      : currentQps > 15
                        ? 'waf-dash-flow-fast'
                        : isBlock || isDeceive
                          ? 'waf-dash-flow-slow'
                          : 'waf-dash-flow'

                    return (
                      <g key={c.id}>
                        <path
                          d={c.d}
                          fill='none'
                          stroke={baseStroke}
                          strokeWidth={c.highlighted ? 2.6 : 1.75}
                          strokeDasharray={
                            !c.active || c.maintenance ? '5 5' : undefined
                          }
                          opacity={baseOpacity}
                          className='transition-opacity duration-200'
                        />
                        {c.active && !c.maintenance && (
                          <path
                            d={c.d}
                            fill='none'
                            stroke={
                              isBlock
                                ? COLORS.block
                                : isDeceive
                                  ? COLORS.deceive
                                  : isEgress
                                    ? COLORS.allow
                                    : c.hasAttacks
                                      ? COLORS.brand
                                      : COLORS.allow
                            }
                            strokeWidth={c.highlighted ? 2.4 : 1.75}
                            strokeLinecap='round'
                            strokeDasharray='5 11'
                            opacity={dashOpacity}
                            className={dashClass}
                          />
                        )}
                      </g>
                    )
                  })}
                </svg>

                {/* 60fps Retina Canvas Layer for Glowing Comet Packets */}
                <canvas
                  ref={canvasRef}
                  className='pointer-events-none absolute inset-0 size-full'
                  aria-hidden='true'
                />

                <div className='mx-auto w-full max-w-[1220px]'>
                {/* Column Stage Headers */}
                <div className='relative z-10 mb-3.5 grid grid-cols-[minmax(220px,1fr)_minmax(320px,1.25fr)_minmax(220px,1fr)] gap-14 xl:gap-20'>
                  <div className='flex items-center justify-between px-1'>
                    <div className='flex items-center gap-1.5 text-xs font-medium text-muted-foreground'>
                      <Globe className='size-3.5 text-sky-500' />
                      <span>{t('Public Entry Sites', '公网入口站点')}</span>
                      <span className='rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums'>
                        {sites.length}
                      </span>
                    </div>
                    {totalPages > 1 && (
                      <div className='flex items-center gap-1'>
                        <Button
                          type='button'
                          variant='ghost'
                          size='icon'
                          className='size-6'
                          disabled={safePage === 0}
                          onClick={() => setPage((p) => Math.max(0, p - 1))}
                        >
                          <ChevronLeft className='size-3.5' />
                        </Button>
                        <span className='font-mono text-[10px] text-muted-foreground tabular-nums'>
                          {safePage + 1}/{totalPages}
                        </span>
                        <Button
                          type='button'
                          variant='ghost'
                          size='icon'
                          className='size-6'
                          disabled={safePage >= totalPages - 1}
                          onClick={() =>
                            setPage((p) => Math.min(totalPages - 1, p + 1))
                          }
                        >
                          <ChevronRight className='size-3.5' />
                        </Button>
                      </div>
                    )}
                  </div>

                  <div className='flex items-center justify-center gap-1.5 text-xs font-medium text-muted-foreground'>
                    <Shield className='size-3.5 text-orange-500' />
                    <span>{t('NanoWAF Gateway', 'NanoWAF 防护网关')}</span>
                    <span className='rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]'>
                      {listenText}
                    </span>
                  </div>

                  <div className='flex items-center justify-end gap-1.5 px-1 text-xs font-medium text-muted-foreground'>
                    <Lock className='size-3 text-emerald-500' />
                    <span>{t('Real Origin Servers', '后端真实站点')}</span>
                    <span className='rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums'>
                      {upstreamNodes.length}
                    </span>
                  </div>
                </div>

                {/* Main 3-Column Interactive Topology Grid (Horizontal Level Alignment) */}
                <div className='relative z-10 grid grid-cols-[minmax(220px,1fr)_minmax(320px,1.25fr)_minmax(220px,1fr)] items-center gap-14 xl:gap-20'>
                  {/* COLUMN 1: PUBLIC ENTRY SITES */}
                  <div className='space-y-2.5'>
                    {visibleSites.map((site) => {
                      const st = siteStats[site.name] ?? {
                        access: 0,
                        blocked: 0,
                        deceived: 0,
                        status_4xx: 0,
                        status_5xx: 0,
                      }
                      const intercepted = st.blocked + st.deceived
                      const certObj = certs.find((c) => c.id === site.cert_id)
                      const isHttps = Boolean(certObj || tlsActive)
                      const hostText =
                        site.hosts && site.hosts.length > 0
                          ? site.hosts.join(', ')
                          : t('* (default)', '* (默认)')
                      const gates = getSiteActiveGates(site, t)
                      const isSelected = activeSelectedSite?.id === site.id
                      const isFocused = focusSiteIds
                        ? focusSiteIds.has(site.id)
                        : false
                      const isDimmed = Boolean(focusSiteIds && !isFocused)

                      const nodeKey = `site:${site.id}`
                      const isDraggingNode = draggingKey === nodeKey

                      return (
                        <div
                          key={site.id}
                          data-topology-node='true'
                          role='button'
                          tabIndex={0}
                          style={getNodeStyle(nodeKey)}
                          onPointerDown={(e) => beginNodeDrag(nodeKey, e)}
                          onClick={() => {
                            if (suppressClickRef.current) return
                            handleSelectSite(site)
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault()
                              handleSelectSite(site)
                            }
                          }}
                          onMouseEnter={() => setHoveredSiteId(site.id)}
                          onMouseLeave={() => setHoveredSiteId(null)}
                          className={cn(
                            'group relative rounded-xl border bg-card/95 px-3.5 py-2.5 text-left shadow-xs backdrop-blur-xs',
                            isDraggingNode
                              ? 'z-30 cursor-grabbing border-orange-500/70 shadow-lg ring-2 ring-orange-500/20'
                              : 'cursor-grab transition-[border-color,box-shadow,opacity] duration-200',
                            !isDraggingNode &&
                              (isSelected
                                ? 'border-orange-500/60 ring-2 ring-orange-500/20'
                                : isFocused
                                  ? 'border-foreground/35 shadow-sm'
                                  : 'border-border/80 hover:border-foreground/30'),
                            !site.enabled && 'opacity-60',
                            isDimmed && 'opacity-40'
                          )}
                        >
                          <span
                            ref={registerPort(`site:${site.id}`)}
                            className={cn(
                              'pointer-events-none absolute top-1/2 -right-1.5 z-20 size-3 -translate-y-1/2 rounded-full border-2 border-card transition-transform',
                              !site.enabled
                                ? 'bg-muted-foreground/40'
                                : site.maintenance_mode
                                  ? 'bg-amber-500'
                                  : isFocused
                                    ? 'scale-125 bg-emerald-500'
                                    : 'bg-sky-500'
                            )}
                          />

                          <div className='flex items-center justify-between gap-2'>
                            <div className='flex min-w-0 items-center gap-2'>
                              <span
                                className={cn(
                                  'size-2 shrink-0 rounded-full',
                                  !site.enabled
                                    ? 'bg-muted-foreground/40'
                                    : site.maintenance_mode
                                      ? 'bg-amber-500'
                                      : 'bg-emerald-500'
                                )}
                              />
                              <span className='truncate text-xs font-semibold text-foreground'>
                                {site.name}
                              </span>
                            </div>
                            <Badge
                              variant={isHttps ? 'outline' : 'secondary'}
                              className='h-4.5 shrink-0 px-1.5 font-mono text-[10px]'
                            >
                              {isHttps ? 'HTTPS' : 'HTTP'}
                            </Badge>
                          </div>

                          <div
                            className='mt-1 truncate font-mono text-[11px] text-muted-foreground'
                            title={`${hostText}${site.path_prefix || '/'}`}
                          >
                            <span className='text-foreground/80'>
                              {hostText}
                            </span>
                            <span>{site.path_prefix || '/'}</span>
                          </div>

                          <div className='mt-2 flex items-center justify-between gap-2 text-[11px]'>
                            <div className='flex items-center gap-2 font-mono tabular-nums'>
                              <span className='text-muted-foreground'>
                                {t('Req', '访问')}{' '}
                                <strong className='font-semibold text-foreground'>
                                  {formatNumber(st.access)}
                                </strong>
                              </span>
                              <span
                                className={
                                  intercepted > 0
                                    ? 'text-red-600 dark:text-red-400'
                                    : 'text-muted-foreground'
                                }
                              >
                                {t('Mit', '拦截')}{' '}
                                <strong className='font-semibold'>
                                  {formatNumber(intercepted)}
                                </strong>
                              </span>
                            </div>
                            {gates.length > 0 && (
                              <div className='flex items-center gap-1'>
                                {gates.slice(0, 2).map((g) => (
                                  <span
                                    key={g.label}
                                    className={cn(
                                      'rounded border px-1 py-0 text-[9px] leading-4 font-medium',
                                      g.tone
                                    )}
                                  >
                                    {g.label}
                                  </span>
                                ))}
                                {gates.length > 2 && (
                                  <span className='text-[10px] text-muted-foreground'>
                                    +{gates.length - 2}
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        </div>
                      )
                    })}
                  </div>

                  {/* COLUMN 2: NANOWAF SHIELD HUB */}
                  <div className='flex flex-col items-stretch'>
                    <div
                      data-topology-node='true'
                      style={getNodeStyle('waf')}
                      onPointerDown={(e) => beginNodeDrag('waf', e)}
                      className={cn(
                        'relative rounded-2xl border border-orange-500/40 bg-card p-3.5 shadow-md',
                        draggingKey === 'waf'
                          ? 'z-30 cursor-grabbing border-orange-500/75 shadow-xl ring-2 ring-orange-500/20'
                          : 'cursor-grab transition-[border-color,box-shadow] duration-200'
                      )}
                    >
                      {wafFlash && (
                        <span
                          key={wafFlash.seq}
                          aria-hidden='true'
                          className={cn(
                            'pointer-events-none absolute inset-0 rounded-2xl',
                            wafFlash.kind === 'allow' && 'waf-flash-allow',
                            wafFlash.kind === 'block' && 'waf-flash-block',
                            wafFlash.kind === 'deceive' && 'waf-flash-deceive'
                          )}
                        />
                      )}

                      <span
                        ref={registerPort('waf:in')}
                        className='pointer-events-none absolute top-1/2 -left-2 z-20 size-3.5 -translate-y-1/2 rounded-full border-2 border-card bg-orange-500 shadow-xs'
                      />
                      <span
                        ref={registerPort('waf:out')}
                        className='pointer-events-none absolute top-1/2 -right-2 z-20 size-3.5 -translate-y-1/2 rounded-full border-2 border-card bg-emerald-500 shadow-xs'
                      />
                      <span
                        ref={registerPort('waf:block')}
                        className='pointer-events-none absolute -bottom-1.5 left-[28%] z-20 size-3 -translate-x-1/2 rounded-full border-2 border-card bg-red-500'
                      />
                      <span
                        ref={registerPort('waf:deceive')}
                        className='pointer-events-none absolute -bottom-1.5 left-[72%] z-20 size-3 -translate-x-1/2 rounded-full border-2 border-card bg-amber-500'
                      />

                      <div className='flex items-center justify-between gap-3'>
                        <div className='flex items-center gap-2.5'>
                          <div className='relative flex size-10 shrink-0 items-center justify-center rounded-xl border border-orange-500/30 bg-orange-500/10'>
                            {!paused && (
                              <span className='waf-radar-pulse pointer-events-none absolute inset-0 rounded-xl border border-orange-500/50' />
                            )}
                            <NanoWafLogo className='size-6' />
                          </div>
                          <div>
                            <div className='flex items-center gap-1.5'>
                              <span className='text-sm font-bold tracking-tight'>
                                NanoWAF
                              </span>
                              <span className='rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-600 dark:text-emerald-400'>
                                {t('ACTIVE', '守护中')}
                              </span>
                            </div>
                            <div className='font-mono text-[11px] text-muted-foreground'>
                              {t(
                                'Rust AST Semantic & Anti-AI WAF',
                                '纯 Rust AST 语义 + 反 AI 网关'
                              )}
                            </div>
                          </div>
                        </div>
                      </div>

                      <div className='mt-3 grid grid-cols-3 gap-1.5 rounded-lg border border-border/60 bg-muted/35 px-2.5 py-2 text-center font-mono tabular-nums'>
                        <div>
                          <div className='text-[10px] text-muted-foreground'>
                            {t('Live QPS', '实时 QPS')}
                          </div>
                          <div className='text-xs font-bold text-foreground'>
                            {formatNumber(currentQps)}
                            <span className='text-[10px] font-normal text-muted-foreground'>
                              /s
                            </span>
                          </div>
                        </div>
                        <div className='border-x border-border/60'>
                          <div className='text-[10px] text-muted-foreground'>
                            {t('P99 Latency', 'P99 耗时')}
                          </div>
                          <div className='text-xs font-bold text-emerald-600 dark:text-emerald-400'>
                            {formatLatencyUs(telemetry?.p99_latency_us)}
                          </div>
                        </div>
                        <div>
                          <div className='text-[10px] text-muted-foreground'>
                            {t('Mitigated', '拦截占比')}
                          </div>
                          <div className='text-xs font-bold text-orange-600 dark:text-orange-400'>
                            {blockRate}%
                          </div>
                        </div>
                      </div>

                      <div className='mt-2.5 grid grid-cols-2 gap-1.5 text-[11px]'>
                        <div className='flex items-center justify-between rounded-md border border-border/60 bg-background/70 px-2 py-1'>
                          <span className='text-muted-foreground'>
                            {t('L0 Protocol', 'L0 协议解码')}
                          </span>
                          <span className='font-mono font-semibold tabular-nums'>
                            {formatNumber(telemetry?.l0_hits ?? 0)}
                          </span>
                        </div>
                        <div className='flex items-center justify-between rounded-md border border-border/60 bg-background/70 px-2 py-1'>
                          <span className='text-muted-foreground'>
                            {t('L1 AST Web', 'L1 AST语义')}
                          </span>
                          <span className='font-mono font-semibold tabular-nums'>
                            {formatNumber(telemetry?.l1_web_hits ?? 0)}
                          </span>
                        </div>
                        <div className='flex items-center justify-between rounded-md border border-border/60 bg-background/70 px-2 py-1'>
                          <span className='text-muted-foreground'>
                            {t('L2 Anti-AI', 'L2 反AI蜜罐')}
                          </span>
                          <span className='font-mono font-semibold tabular-nums'>
                            {formatNumber(telemetry?.l2_agent_hits ?? 0)}
                          </span>
                        </div>
                        <div className='flex items-center justify-between rounded-md border border-border/60 bg-background/70 px-2 py-1'>
                          <span className='text-muted-foreground'>
                            {t('L3 Resp DLP', 'L3 响应DLP')}
                          </span>
                          <span className='font-mono font-semibold tabular-nums'>
                            {formatNumber(telemetry?.l3_response_hits ?? 0)}
                          </span>
                        </div>
                      </div>

                      <div
                        className={cn(
                          'mt-2.5 flex items-start gap-2 rounded-lg border px-2.5 py-1.5 text-[11px] transition-colors',
                          !verdict
                            ? 'border-border/60 bg-muted/25 text-muted-foreground'
                            : verdict.kind === 'allow'
                              ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                              : verdict.kind === 'block'
                                ? 'border-red-500/35 bg-red-500/10 text-red-700 dark:text-red-300'
                                : 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                        )}
                      >
                        {!verdict ? (
                          <Activity className='mt-0.5 size-3.5 shrink-0 opacity-70' />
                        ) : verdict.kind === 'allow' ? (
                          <ShieldCheck className='mt-0.5 size-3.5 shrink-0' />
                        ) : verdict.kind === 'block' ? (
                          <ShieldAlert className='mt-0.5 size-3.5 shrink-0' />
                        ) : (
                          <Bot className='mt-0.5 size-3.5 shrink-0' />
                        )}
                        <div className='min-w-0 flex-1'>
                          {verdict ? (
                            <>
                              <div className='flex items-center justify-between gap-2 font-medium'>
                                <span className='truncate'>
                                  {verdict.title}
                                </span>
                                {verdict.latencyUs !== undefined && (
                                  <span className='shrink-0 font-mono text-[10px] opacity-80'>
                                    {formatLatencyUs(verdict.latencyUs)}
                                  </span>
                                )}
                              </div>
                              <div
                                className='truncate font-mono text-[10px] opacity-80'
                                title={verdict.detail}
                              >
                                {verdict.detail}
                              </div>
                            </>
                          ) : (
                            <span className='leading-snug'>
                              {t(
                                'Inspecting traffic · Use Live Test above to watch real-time allow & block flows',
                                '实时守护中 · 点击右上角「实景演练」即时观测放行与拦截链路'
                              )}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* COLUMN 3: REAL ORIGIN UPSTREAM SERVERS */}
                  <div className='space-y-2.5'>
                    {upstreamNodes.map((up, idx) => {
                      const probe = probes[up.key]
                      const isFocused = focusUpstreamKeys
                        ? focusUpstreamKeys.has(up.key)
                        : false
                      const isDimmed = Boolean(focusUpstreamKeys && !isFocused)
                      const flashSeq = upstreamFlash[up.key]

                      const upNodeKey = `up:${up.key}`
                      const isDraggingUp = draggingKey === upNodeKey

                      return (
                        <div
                          key={up.key}
                          data-topology-node='true'
                          style={getNodeStyle(upNodeKey)}
                          onPointerDown={(e) => beginNodeDrag(upNodeKey, e)}
                          onMouseEnter={() => setHoveredUpstreamKey(up.key)}
                          onMouseLeave={() => setHoveredUpstreamKey(null)}
                          className={cn(
                            'relative rounded-xl border bg-card/95 px-3.5 py-2.5 shadow-xs backdrop-blur-xs',
                            isDraggingUp
                              ? 'z-30 cursor-grabbing border-emerald-500/70 shadow-lg ring-2 ring-emerald-500/20'
                              : 'cursor-grab transition-[border-color,box-shadow,opacity] duration-200',
                            !isDraggingUp &&
                              (isFocused
                                ? 'border-emerald-500/60 ring-2 ring-emerald-500/20'
                                : 'border-border/80 hover:border-emerald-500/45'),
                            !up.anyActive && 'opacity-65',
                            isDimmed && 'opacity-40'
                          )}
                        >
                          {flashSeq && (
                            <span
                              key={flashSeq}
                              aria-hidden='true'
                              className='waf-flash-allow pointer-events-none absolute inset-0 rounded-xl'
                            />
                          )}

                          <span
                            ref={registerPort(`up:${up.key}`)}
                            className={cn(
                              'pointer-events-none absolute top-1/2 -left-1.5 z-20 size-3 -translate-y-1/2 rounded-full border-2 border-card transition-transform',
                              !up.anyActive
                                ? up.allMaintenance
                                  ? 'bg-amber-500'
                                  : 'bg-muted-foreground/40'
                                : probe?.status === 'unreachable'
                                  ? 'bg-red-500'
                                  : isFocused
                                    ? 'scale-125 bg-emerald-500'
                                    : 'bg-emerald-500'
                            )}
                          />

                          <div className='flex items-center justify-between gap-2'>
                            <div className='flex min-w-0 items-center gap-2'>
                              <div className='flex size-6 shrink-0 items-center justify-center rounded-md border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'>
                                <Server className='size-3.5' />
                              </div>
                              <span className='truncate text-xs font-semibold text-foreground'>
                                {t('Origin Server', '真实源站')}
                                {upstreamNodes.length > 1 ? ` #${idx + 1}` : ''}
                              </span>
                            </div>
                            <div className='flex shrink-0 items-center gap-1'>
                              {up.isLoadBalanced && (
                                <Badge
                                  variant='secondary'
                                  className='h-4.5 px-1 font-mono text-[9px]'
                                >
                                  LB
                                </Badge>
                              )}
                              <Badge
                                variant='outline'
                                className='h-4.5 px-1.5 font-mono text-[10px]'
                              >
                                {up.protocol}
                              </Badge>
                            </div>
                          </div>

                          <div
                            className='mt-1.5 truncate rounded bg-muted/50 px-2 py-0.5 font-mono text-[11px] font-medium text-foreground'
                            title={up.url}
                          >
                            {up.hostPort}
                          </div>

                          <div className='mt-2 flex items-center justify-between gap-2 text-[11px]'>
                            <span className='truncate font-mono text-muted-foreground tabular-nums'>
                              {up.allMaintenance ? (
                                <span className='inline-flex items-center gap-1 text-amber-600 dark:text-amber-400'>
                                  <AlertTriangle className='size-3' />
                                  {t('503 Maint', '维护 503')}
                                </span>
                              ) : (
                                <>
                                  {t('Clean', '洁净回源')}{' '}
                                  <strong className='font-semibold text-emerald-600 dark:text-emerald-400'>
                                    {formatNumber(up.forwardedCount)}
                                  </strong>
                                </>
                              )}
                            </span>

                            <button
                              type='button'
                              onClick={() => probeOneUpstream(up.url, up.key)}
                              disabled={probe?.status === 'loading'}
                              className={cn(
                                'inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10px] transition-colors',
                                !probe
                                  ? 'border-border/70 bg-background text-muted-foreground hover:border-foreground/30 hover:text-foreground'
                                  : probe.status === 'loading'
                                    ? 'border-border/70 bg-muted text-muted-foreground'
                                    : probe.status === 'reachable'
                                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                                      : 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300'
                              )}
                              title={
                                probe?.status === 'unreachable'
                                  ? probe.error ||
                                    t('Origin unreachable', '源站不可达')
                                  : t(
                                      'Probe real upstream server connectivity',
                                      '点击实时探测后端真实源站连通性'
                                    )
                              }
                            >
                              {!probe ? (
                                <>
                                  <Wifi className='size-2.5' />
                                  {t('Probe', '测连通')}
                                </>
                              ) : probe.status === 'loading' ? (
                                <>
                                  <Loader2 className='size-2.5 animate-spin' />
                                  {t('Checking', '检测中')}
                                </>
                              ) : probe.status === 'reachable' ? (
                                <>
                                  <CheckCircle2 className='size-2.5' />
                                  {probe.statusCode
                                    ? `${probe.statusCode} · `
                                    : ''}
                                  {probe.latencyMs}ms
                                </>
                              ) : (
                                <>
                                  <XCircle className='size-2.5' />
                                  {t('Offline', '不可达')}
                                </>
                              )}
                            </button>
                          </div>

                          {up.siteNames.length > 1 && (
                            <div
                              className='mt-1.5 truncate border-t border-border/50 pt-1 text-[10px] text-muted-foreground'
                              title={`${t('Shared by', '共享源站')}: ${up.siteNames.join(', ')}`}
                            >
                              {t(
                                `Serves ${up.siteNames.length} sites`,
                                `承接 ${up.siteNames.length} 个入口`
                              )}
                              : {up.siteNames.join(' / ')}
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                </div>

                {/* Row 2: Deflection Sinks cleanly centered directly below NanoWAF */}
                <div className='relative z-10 mt-8 grid grid-cols-[minmax(220px,1fr)_minmax(320px,1.25fr)_minmax(220px,1fr)] gap-14 xl:gap-20'>
                  <div />
                  <div className='grid grid-cols-2 gap-3'>
                    <Link
                      to='/attack'
                      data-topology-node='true'
                      draggable={false}
                      style={getNodeStyle('sink:block')}
                      onPointerDown={(e) => beginNodeDrag('sink:block', e)}
                      onClick={(e) => {
                        if (suppressClickRef.current) e.preventDefault()
                      }}
                      className={cn(
                        'group relative rounded-xl border border-red-500/30 bg-card/95 px-3 py-2.5 shadow-2xs hover:border-red-500/60',
                        draggingKey === 'sink:block'
                          ? 'z-30 cursor-grabbing border-red-500/70 shadow-lg'
                          : 'cursor-grab transition-[border-color,box-shadow] duration-200'
                      )}
                    >
                      {sinkFlash?.target === 'block' && (
                        <span
                          key={sinkFlash.seq}
                          aria-hidden='true'
                          className='waf-flash-block pointer-events-none absolute inset-0 rounded-xl'
                        />
                      )}
                      <span
                        ref={registerPort('sink:block')}
                        className='pointer-events-none absolute -top-1.5 left-1/2 z-20 size-2.5 -translate-x-1/2 rounded-full border-2 border-card bg-red-500'
                      />
                      <div className='flex items-center justify-between gap-1'>
                        <span className='inline-flex items-center gap-1 text-[11px] font-medium text-red-600 dark:text-red-400'>
                          <ShieldBan className='size-3.5' />
                          {t('Blocked (403)', '硬拦截 (403)')}
                        </span>
                        <ExternalLink className='size-3 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100' />
                      </div>
                      <div className='mt-1 flex items-baseline justify-between'>
                        <span className='font-mono text-base font-bold tabular-nums'>
                          {formatNumber(totalBlocked)}
                        </span>
                        <span className='text-[10px] text-muted-foreground'>
                          {t('Dropped', '源站外丢弃')}
                        </span>
                      </div>
                    </Link>

                    <Link
                      to='/deception'
                      data-topology-node='true'
                      draggable={false}
                      style={getNodeStyle('sink:deceive')}
                      onPointerDown={(e) => beginNodeDrag('sink:deceive', e)}
                      onClick={(e) => {
                        if (suppressClickRef.current) e.preventDefault()
                      }}
                      className={cn(
                        'group relative rounded-xl border border-amber-500/30 bg-card/95 px-3 py-2.5 shadow-2xs hover:border-amber-500/60',
                        draggingKey === 'sink:deceive'
                          ? 'z-30 cursor-grabbing border-amber-500/70 shadow-lg'
                          : 'cursor-grab transition-[border-color,box-shadow] duration-200'
                      )}
                    >
                      {sinkFlash?.target === 'deceive' && (
                        <span
                          key={sinkFlash.seq}
                          aria-hidden='true'
                          className='waf-flash-deceive pointer-events-none absolute inset-0 rounded-xl'
                        />
                      )}
                      <span
                        ref={registerPort('sink:deceive')}
                        className='pointer-events-none absolute -top-1.5 left-1/2 z-20 size-2.5 -translate-x-1/2 rounded-full border-2 border-card bg-amber-500'
                      />
                      <div className='flex items-center justify-between gap-1'>
                        <span className='inline-flex items-center gap-1 text-[11px] font-medium text-amber-600 dark:text-amber-400'>
                          <Radar className='size-3.5' />
                          {t('Honeypot', '蜜罐黑洞')}
                        </span>
                        <ExternalLink className='size-3 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100' />
                      </div>
                      <div className='mt-1 flex items-baseline justify-between'>
                        <span className='font-mono text-base font-bold tabular-nums'>
                          {formatNumber(totalDeceived)}
                        </span>
                        <span className='text-[10px] text-muted-foreground tabular-nums'>
                          {t(
                            `${dashboard?.quarantined_clients ?? 0} jailed`,
                            `隔离 ${dashboard?.quarantined_clients ?? 0}`
                          )}
                        </span>
                      </div>
                    </Link>
                  </div>
                  <div />
                </div>
                </div>
              </div>

              {/* Floating Canvas Zoom & Layout Reset Controls */}
              <div
                data-topology-ui='true'
                className='absolute right-3 bottom-3 z-30 flex items-center gap-0.5 rounded-lg border border-border/80 bg-card/95 p-0.5 shadow-xs backdrop-blur-xs'
              >
                <Button
                  type='button'
                  variant='ghost'
                  size='icon'
                  className='size-6.5'
                  onClick={() => adjustZoom(-0.15)}
                  disabled={zoom <= 0.65}
                  title={t('Zoom out', '缩小')}
                >
                  <ZoomOut className='size-3.5' />
                </Button>
                <button
                  type='button'
                  onClick={() => setZoom(1)}
                  className='min-w-[40px] px-1 font-mono text-[10px] text-muted-foreground tabular-nums hover:text-foreground'
                  title={t('Reset zoom to 100%', '恢复 100% 缩放')}
                >
                  {Math.round(zoom * 100)}%
                </button>
                <Button
                  type='button'
                  variant='ghost'
                  size='icon'
                  className='size-6.5'
                  onClick={() => adjustZoom(0.15)}
                  disabled={zoom >= 1.5}
                  title={t('Zoom in', '放大')}
                >
                  <ZoomIn className='size-3.5' />
                </Button>
                {hasCustomLayout && (
                  <>
                    <span className='mx-0.5 h-3.5 w-px bg-border' />
                    <Button
                      type='button'
                      variant='ghost'
                      size='sm'
                      className='h-6.5 gap-1 px-2 text-[11px]'
                      onClick={resetLayout}
                      title={t('Reset node positions and view', '一键复位节点位置与视图')}
                    >
                      <RotateCcw className='size-3' />
                      {t('Reset', '复位')}
                    </Button>
                  </>
                )}
              </div>
            </div>

            {/* Bottom Legend & Selected Site Route Inspector Strip */}
            <div className='flex flex-wrap items-center justify-between gap-3 border-t border-border/60 bg-card px-5 py-2.5 text-xs'>
              {activeSelectedSite ? (
                <>
                  <div className='flex min-w-0 flex-wrap items-center gap-2'>
                    <Badge variant='secondary' className='font-medium'>
                      {t('Traced Route', '已追踪链路')}
                    </Badge>
                    <span className='font-semibold text-foreground'>
                      {activeSelectedSite.name}
                    </span>
                    <span className='font-mono text-muted-foreground'>
                      {activeSelectedSite.hosts?.length
                        ? activeSelectedSite.hosts[0]
                        : '*'}
                      {activeSelectedSite.path_prefix || '/'}
                    </span>
                    <ArrowRight className='size-3 text-muted-foreground' />
                    <span className='font-medium text-orange-600 dark:text-orange-400'>
                      NanoWAF
                    </span>
                    <ArrowRight className='size-3 text-muted-foreground' />
                    <span className='font-mono text-emerald-600 dark:text-emerald-400'>
                      {getSiteUpstreams(activeSelectedSite)
                        .map((u) => parseUpstreamDisplay(u).hostPort)
                        .join(', ')}
                    </span>
                  </div>

                  <div className='flex items-center gap-1.5'>
                    {onEditSite && (
                      <Button
                        type='button'
                        variant='outline'
                        size='sm'
                        className='h-7 gap-1 px-2 text-xs'
                        onClick={() => onEditSite(activeSelectedSite)}
                      >
                        <Pencil className='size-3' />
                        {t('Edit Site', '编辑站点')}
                      </Button>
                    )}
                    <Button
                      type='button'
                      variant='outline'
                      size='sm'
                      asChild
                      className='h-7 gap-1 px-2 text-xs'
                    >
                      <Link
                        to='/attack'
                        search={{ site: activeSelectedSite.name }}
                      >
                        <Send className='size-3' />
                        {t('Attack Logs', '攻击日志')}
                      </Link>
                    </Button>
                    <Button
                      type='button'
                      variant='ghost'
                      size='sm'
                      className='h-7 px-1.5 text-xs text-muted-foreground'
                      onClick={() => {
                        setInternalSelectedId(null)
                        onSelectSite?.(null)
                      }}
                    >
                      <X className='size-3.5' />
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <div className='flex flex-wrap items-center gap-4 text-[11px] text-muted-foreground'>
                    <span className='inline-flex items-center gap-1.5'>
                      <span className='size-2 rounded-full bg-emerald-500' />
                      {t(
                        'Clean traffic forwarded to real origin',
                        '正常洁净流量（安全回源至真实站点）'
                      )}
                    </span>
                    <span className='inline-flex items-center gap-1.5'>
                      <span className='size-2 rounded-full bg-red-500' />
                      {t(
                        'Attacks blocked at WAF shield',
                        '恶意攻击（于 WAF 盾牌前拦截丢弃）'
                      )}
                    </span>
                    <span className='inline-flex items-center gap-1.5'>
                      <span className='size-2 rounded-full bg-amber-500' />
                      {t(
                        'AI / Scanners routed to honeypot sinkhole',
                        'AI / 扫描器（分流至蜜罐黑洞）'
                      )}
                    </span>
                  </div>
                  <div className='inline-flex items-center gap-1.5 text-[11px] text-muted-foreground'>
                    <Move className='size-3 opacity-70' />
                    <span>
                      {t(
                        'Drag nodes or canvas to arrange · Click any site to trace its full path',
                        '可拖拽节点或画布自由排布 · 点击任意站点高亮追踪完整回源链路'
                      )}
                    </span>
                  </div>
                </>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}
