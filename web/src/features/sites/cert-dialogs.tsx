import { useState } from 'react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'

interface CertDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: () => void
}

export function UploadCertDialog({
  open,
  onOpenChange,
  onCreated,
}: CertDialogProps) {
  const { t } = useI18n()
  const [name, setName] = useState('')
  const [domains, setDomains] = useState('')
  const [certPem, setCertPem] = useState('')
  const [keyPem, setKeyPem] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async () => {
    const domList = domains
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (!name.trim() || !certPem.trim() || !keyPem.trim()) {
      setError(
        t(
          'Enter a certificate name, certificate PEM, and private key PEM',
          '请完整填写证书名称、证书 PEM 和私钥 PEM'
        )
      )
      return
    }
    setSaving(true)
    setError(null)
    try {
      await api.uploadCert({
        name: name.trim(),
        domains: domList,
        cert_pem: certPem.trim(),
        key_pem: keyPem.trim(),
      })
      toast.success(
        t('SSL certificate uploaded with hot reload', 'SSL 证书已上传并热加载')
      )
      setName('')
      setDomains('')
      setCertPem('')
      setKeyPem('')
      onCreated()
      onOpenChange(false)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : t('Certificate validation failed', '证书校验失败')
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-2xl'>
        <DialogHeader>
          <DialogTitle>
            {t('Upload PEM Certificate', '上传 PEM 证书')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Supports X.509 certificate chains with PKCS#8, RSA, or ECDSA private keys. Hot reloads immediately.',
              '支持 X.509 证书链与 PKCS#8 / RSA / ECDSA 私钥，上传后即时生效'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-2'>
              <Label>{t('Certificate Name *', '证书名称 *')}</Label>
              <Input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t(
                  'e.g. example.com wildcard',
                  '例如：example.com 泛域名'
                )}
              />
            </div>
            <div className='grid gap-2'>
              <Label>
                {t('Matched Domains (comma-separated)', '匹配域名（逗号分隔）')}
              </Label>
              <Input
                value={domains}
                onChange={(e) => setDomains(e.target.value)}
                placeholder='example.com, *.example.com'
                className='font-mono text-xs'
              />
            </div>
          </div>
          <div className='grid gap-2'>
            <Label>{t('Certificate Chain (PEM) *', '证书公钥 (PEM) *')}</Label>
            <Textarea
              rows={5}
              value={certPem}
              onChange={(e) => setCertPem(e.target.value)}
              placeholder='-----BEGIN CERTIFICATE-----'
              className='font-mono text-xs'
            />
          </div>
          <div className='grid gap-2'>
            <Label>{t('Private Key (PEM) *', '证书私钥 (PEM) *')}</Label>
            <Textarea
              rows={5}
              value={keyPem}
              onChange={(e) => setKeyPem(e.target.value)}
              placeholder='-----BEGIN PRIVATE KEY-----'
              className='font-mono text-xs'
            />
          </div>
        </div>

        <DialogFooter className='sm:justify-between'>
          <span className='self-center text-xs text-destructive'>{error}</span>
          <div className='flex items-center gap-2'>
            <Button variant='outline' onClick={() => onOpenChange(false)}>
              {t('Cancel', '取消')}
            </Button>
            <Button onClick={handleSubmit} disabled={saving}>
              {saving
                ? t('Validating...', '校验中...')
                : t('Upload Certificate', '上传证书')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function SelfSignedCertDialog({
  open,
  onOpenChange,
  onCreated,
}: CertDialogProps) {
  const { t } = useI18n()
  const [name, setName] = useState('Local Self-Signed TLS')
  const [domains, setDomains] = useState('localhost, 127.0.0.1')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async () => {
    const domList = domains
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (!name.trim() || domList.length === 0) {
      setError(
        t(
          'Enter a certificate name and at least one domain or IP',
          '请填写证书名称与至少一个域名或 IP'
        )
      )
      return
    }
    setSaving(true)
    setError(null)
    try {
      await api.generateSelfSignedCert({ name: name.trim(), domains: domList })
      toast.success(
        t('Self-signed certificate generated', '自签名证书已签发'),
        {
          description: domList.join(', '),
        }
      )
      onCreated()
      onOpenChange(false)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : t('Failed to generate certificate', '签发失败')
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-md'>
        <DialogHeader>
          <DialogTitle>
            {t('Generate Self-Signed Certificate', '一键签发自签名证书')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Generate an HTTPS certificate for testing or internal use and hot reload it into the SNI resolver',
              '生成测试或内网环境 HTTPS 证书并立即热加载至 SNI 解析器'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-2'>
            <Label>{t('Certificate Name', '证书名称')}</Label>
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className='grid gap-2'>
            <Label>
              {t(
                'SAN Domains or IPs (comma or newline separated)',
                'SAN 域名或 IP（逗号或换行分隔）'
              )}
            </Label>
            <Textarea
              rows={3}
              value={domains}
              onChange={(e) => setDomains(e.target.value)}
              placeholder='example.local, *.example.local, 127.0.0.1'
              className='font-mono text-xs'
            />
          </div>
        </div>

        <DialogFooter className='sm:justify-between'>
          <span className='self-center text-xs text-destructive'>{error}</span>
          <div className='flex items-center gap-2'>
            <Button variant='outline' onClick={() => onOpenChange(false)}>
              {t('Cancel', '取消')}
            </Button>
            <Button onClick={handleSubmit} disabled={saving}>
              {saving ? t('Generating...', '签发中...') : t('Generate', '立即签发')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
