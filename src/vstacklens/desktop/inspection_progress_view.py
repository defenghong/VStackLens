"""Keep the shared progress controls scoped to the selected product tab."""
from contextlib import contextmanager
from functools import wraps

PRODUCTS=('vcenter','nsx','avi')


def progress_view(product=None):
    def decorate(method):
        @wraps(method)
        def call(self,*args,**kwargs):
            source=product or getattr(self,'_inspection_progress_product','vcenter')
            if method.__name__=='_inspection_progress' and args:
                stage=args[0].stage
                source=next((p for p in PRODUCTS if stage=='collecting_'+p or stage.startswith(p+'.')),source)
                self._inspection_progress_product=source
            with self._inspection_progress_view_for(source):
                return method(self,*args,**kwargs)
        return call
    return decorate


class InspectionProgressViewMixin:
    def _current_connection_product(self):
        index=self.product_connection_tabs.currentIndex()
        return PRODUCTS[index] if 0<=index<len(PRODUCTS) else 'vcenter'

    def _capture_inspection_progress_view(self):
        return dict(stage=self.stage_label.text(),status=self.status_label.text(),
            minimum=self.progress_bar.minimum(),maximum=self.progress_bar.maximum(),value=self.progress_bar.value(),
            html=self.result_summary.toHtml(),diagnostic=getattr(self,'_last_connection_diagnostic',''),
            copy_enabled=self.copy_diagnostic_button.isEnabled())

    @staticmethod
    def _idle_inspection_progress_view():
        return dict(stage='等待开始',status='选择产品并填写对应目标的连接资料后启动。',
                    minimum=0,maximum=100,value=0,html='',diagnostic='',copy_enabled=False)

    def _restore_inspection_progress_view(self,state):
        self.stage_label.setText(state['stage']);self.status_label.setText(state['status'])
        self.progress_bar.setRange(state['minimum'],state['maximum']);self.progress_bar.setValue(state['value'])
        self.result_summary.setHtml(state['html'])
        self._last_connection_diagnostic=state['diagnostic']
        self.copy_diagnostic_button.setEnabled(state['copy_enabled'])

    def _ensure_inspection_progress_views(self):
        if not hasattr(self,'_inspection_progress_views'):
            self._inspection_progress_views={'vcenter':self._capture_inspection_progress_view()}
            self._displayed_progress_product='vcenter'

    def _product_connection_tab_changed(self,*_args):
        self.product_connection_tabs.updateGeometry()
        if not hasattr(self,'stage_label'):return
        self._ensure_inspection_progress_views()
        self._inspection_progress_views[self._displayed_progress_product]=self._capture_inspection_progress_view()
        product=self._current_connection_product()
        self._displayed_progress_product=product
        self._restore_inspection_progress_view(self._inspection_progress_views.get(product,self._idle_inspection_progress_view()))
        if hasattr(self,'current_object_label'):self._update_current_object_bar()

    @contextmanager
    def _inspection_progress_view_for(self,product):
        self._ensure_inspection_progress_views()
        if getattr(self,'_progress_view_override',None)==product:
            yield;return
        visible=self._displayed_progress_product
        previous_override=getattr(self,'_progress_view_override',None)
        self._inspection_progress_views[visible]=self._capture_inspection_progress_view()
        if visible!=product:
            self._restore_inspection_progress_view(self._inspection_progress_views.get(product,self._idle_inspection_progress_view()))
        self._progress_view_override=product
        try:yield
        finally:
            self._inspection_progress_views[product]=self._capture_inspection_progress_view()
            self._progress_view_override=previous_override
            if visible!=product:self._restore_inspection_progress_view(self._inspection_progress_views[visible])
