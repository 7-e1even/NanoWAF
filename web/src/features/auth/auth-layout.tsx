import { ThemeSwitch } from '@/components/theme-switch'
import { NanoWafLogo } from '@/components/nanowaf-logo'

type AuthLayoutProps = {
  children: React.ReactNode
}

export function AuthLayout({ children }: AuthLayoutProps) {
  return (
    <div className='relative container grid h-svh max-w-none items-center justify-center'>
      <div className='fixed top-4 right-4'>
        <ThemeSwitch />
      </div>
      <div className='mx-auto flex w-full max-w-sm flex-col justify-center space-y-2 py-8'>
        <div className='mb-4 flex items-center justify-center gap-2.5'>
          <NanoWafLogo className='size-8 text-foreground' />
          <h1 className='text-xl font-semibold tracking-tight'>NanoWAF</h1>
        </div>
        {children}
      </div>
    </div>
  )
}
