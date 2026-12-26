declare global {
  namespace NodeJS {
    interface ProcessEnv {
      DATABASE_URL: string
      OTSERVER_RELEASE_CHECKS?: 'off' | 'on'
      OTSERVER_SECRET: string
      OTSERVER_VERSION?: string
      OTSERVER_WORKER_MODE?: 'external' | 'standalone'
    }
  }
}

export {}
