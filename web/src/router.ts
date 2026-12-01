import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from '@/stores/auth'

import LoginView from '@/views/LoginView.vue'
import RegisterView from '@/views/RegisterView.vue'
import InboxView from '@/views/InboxView.vue'
import SentView from '@/views/SentView.vue'
import ComposeView from '@/views/ComposeView.vue'
import DriveView from '@/views/DriveView.vue'
import SharedWithMeView from '@/views/SharedWithMeView.vue'
import FileDetailView from '@/views/FileDetailView.vue'
import AuditView from '@/views/AuditView.vue'

const PROTECTED_ROUTES = [
  '/inbox',
  '/sent',
  '/compose',
  '/drive',
  '/drive/shared',
  '/audit',
]

const AUTH_ROUTES = ['/login', '/register']

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/',
      redirect: '/login',
    },
    {
      path: '/login',
      component: LoginView,
    },
    {
      path: '/register',
      component: RegisterView,
    },
    {
      path: '/inbox',
      component: InboxView,
    },
    {
      path: '/sent',
      component: SentView,
    },
    {
      path: '/compose',
      component: ComposeView,
    },
    {
      path: '/drive',
      component: DriveView,
    },
    {
      path: '/drive/shared',
      component: SharedWithMeView,
    },
    {
      path: '/drive/:id',
      component: FileDetailView,
    },
    {
      path: '/audit',
      component: AuditView,
    },
  ],
})

router.beforeEach(async (to, _from, next) => {
  const authStore = useAuthStore()

  // Try to refresh session from a cookie if we don't have a user yet.
  // Await so the guard decision is based on the refreshed auth state.
  if (authStore.user === null) {
    await authStore.refresh()
  }

  const isAuthed = authStore.isAuthenticated

  const isProtected = PROTECTED_ROUTES.includes(to.path)
  const isAuthRoute = AUTH_ROUTES.includes(to.path)

  if (isProtected && !isAuthed) {
    next('/login')
    return
  }

  if (isAuthRoute && isAuthed) {
    next('/drive')
    return
  }

  next()
})

export default router
