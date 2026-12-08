#include <stdio.h>
#include <dlfcn.h>
#include <string.h>
int main(int argc, char **argv) {
  const char *libs[]={"/usr/lib/libvideo-capture.so.0.1.0","/usr/lib/libvideo-capture-impl-sec.so","/usr/lib/libdisplay-capture-api.so.0.0"};
  const char *symbols[][4]={{"secvideo_api_capture_video_main","secvideo_api_capture_screen",NULL},{"scaler_capture",NULL},{"dc_request_capture_sync","dc_request_capture_to_file_sync",NULL}};
  if(argc!=2) return 2;
  if(!strcmp(argv[1],"hello")) {puts("ARM helper ready");return 0;}
  int i=argv[1][0]-'0';
  if(strlen(argv[1])!=1||i<0||i>2)return 2;
  void *h=dlopen(libs[i],RTLD_NOW|RTLD_LOCAL);
  if(!h){fprintf(stderr,"dlopen: %s\n",dlerror());return 3;}
  puts("dlopen: OK");
  for(int j=0;symbols[i][j];j++){
    dlerror(); void *p=dlsym(h,symbols[i][j]); const char *e=dlerror();
    printf("%s: %s\n",symbols[i][j],(!e&&p)?"resolved":"missing");
  }
  /* No capture calls. Process exit releases mappings. */
  return 0;
}
