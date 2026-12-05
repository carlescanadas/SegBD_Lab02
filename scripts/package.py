"""Distribuye solamente código y documentación conocidos, nunca los datos de ejecución."""
from zipfile import ZipFile, ZIP_DEFLATED
from project_files import ROOT, source_files
output = ROOT/'SegBD_Lab02_fuentes.zip'
files = list(source_files())
with ZipFile(output,'w',ZIP_DEFLATED) as archive:
    for path in files:
        archive.write(path,'SegBD_Lab02/'+path.relative_to(ROOT).as_posix())
print('Creado',output,'con',len(files),'archivos de fuentes; sin estado privado ni evidencias.')
