#include <glib.h>

#include <fcntl.h>
#include <unistd.h>

int main() {
  int pipeDescriptors[2] = {-1, -1};
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
  if (::pipe2(pipeDescriptors, O_CLOEXEC | O_NONBLOCK) != 0) return 1;
#pragma clang diagnostic pop
  for (int descriptor : pipeDescriptors) {
    if ((::fcntl(descriptor, F_GETFD) & FD_CLOEXEC) == 0 ||
        (::fcntl(descriptor, F_GETFL) & O_NONBLOCK) == 0) {
      ::close(pipeDescriptors[0]);
      ::close(pipeDescriptors[1]);
      return 2;
    }
  }
  ::close(pipeDescriptors[0]);
  ::close(pipeDescriptors[1]);

  GMainContext* context = g_main_context_new();
  if (!context) return 3;
  g_main_context_unref(context);
  return 0;
}
