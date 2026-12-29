import { createFileRoute } from '@tanstack/react-router'
import { CaptchaGuardPage } from '@/features/captcha'

export const Route = createFileRoute('/_authenticated/captcha/')({
  component: CaptchaGuardPage,
})
