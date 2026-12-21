# FILE IN ONE LINE: a quick first look at the Kaggle healthcare dataset (first
# rows, column names and data types). It does not change the data.
import pandas as pd
df = pd.read_csv("healthcare_dataset.csv")
print(df.head())
print(df.columns)
print(df.dtypes)